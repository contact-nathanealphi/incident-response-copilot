"""Markdown runbook and postmortem parser, section chunker, and SQLite ingester."""

from __future__ import annotations

import argparse
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from google import genai
from google.genai import types

from src.cache_and_metrics import MetricsTracker, SQLiteCache, sha256_text
from src.config import Settings, settings
from src.db import ensure_content_hash_column, get_connection, init_db

VALID_DOC_TYPES = frozenset({"runbook", "postmortem"})
REQUIRED_FIELDS = ("doc_title", "doc_type", "service", "error_codes")
SECTION_SPLIT_RE = re.compile(r"^##\s+(.+)$", re.MULTILINE)


@dataclass(frozen=True)
class ParsedDocument:
    """Parsed frontmatter metadata and Markdown body for an operational document."""

    doc_title: str
    doc_type: str
    service: str
    error_codes: str
    source_path: str
    body: str


def _parse_frontmatter(text: str, path: Path) -> tuple[dict[str, str], str]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError(f"Missing frontmatter delimiter in {path}")

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break

    if end_idx is None:
        raise ValueError(f"Unterminated frontmatter block in {path}")

    metadata: dict[str, str] = {}
    for line in lines[1:end_idx]:
        stripped = line.strip()
        if not stripped:
            continue
        if ":" not in stripped:
            raise ValueError(f"Invalid frontmatter line in {path}: {line!r}")
        key, value = stripped.split(":", 1)
        metadata[key.strip()] = value.strip().strip('"').strip("'")

    body = "\n".join(lines[end_idx + 1 :]).strip()
    return metadata, body


def parse_markdown_document(path: Path, base_dir: Path | None = None) -> ParsedDocument:
    """Read and validate a runbook or postmortem Markdown file."""
    text = path.read_text(encoding="utf-8")
    metadata, body = _parse_frontmatter(text, path)

    for field_name in REQUIRED_FIELDS:
        if not metadata.get(field_name):
            raise ValueError(f"Missing required frontmatter field '{field_name}' in {path}")

    doc_type = metadata["doc_type"]
    if doc_type not in VALID_DOC_TYPES:
        raise ValueError(f"Invalid doc_type '{doc_type}' in {path}; expected {sorted(VALID_DOC_TYPES)}")

    codes = [code.strip() for code in metadata["error_codes"].split(",") if code.strip()]
    if not codes:
        raise ValueError(f"Field 'error_codes' contains no valid codes in {path}")

    if base_dir is not None:
        try:
            source_path = path.relative_to(base_dir).as_posix()
        except ValueError:
            source_path = path.name
    else:
        source_path = path.name

    return ParsedDocument(
        doc_title=metadata["doc_title"],
        doc_type=doc_type,
        service=metadata["service"],
        error_codes=", ".join(codes),
        source_path=source_path,
        body=body,
    )


def _split_long_section(section_title: str, body_text: str, max_chars: int) -> list[tuple[str, str]]:
    header = f"## {section_title}\n"
    full_chunk = f"{header}{body_text}".strip()
    if len(full_chunk) <= max_chars:
        return [(section_title, full_chunk)]

    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", body_text) if p.strip()]
    chunks: list[tuple[str, str]] = []
    current_parts: list[str] = []

    for para in paragraphs:
        candidate = f"{header}" + "\n\n".join([*current_parts, para])
        if current_parts and len(candidate) > max_chars:
            chunks.append((section_title, f"{header}" + "\n\n".join(current_parts)))
            current_parts = [para]
        else:
            current_parts.append(para)

    if current_parts:
        chunks.append((section_title, f"{header}" + "\n\n".join(current_parts)))

    return chunks


def chunk_markdown_by_section(body: str, max_chars: int = 1600) -> list[tuple[str, str]]:
    """Split Markdown body on level-2 headings while keeping chunks self-contained."""
    matches = list(SECTION_SPLIT_RE.finditer(body))
    chunks: list[tuple[str, str]] = []

    preamble = body[: matches[0].start()] if matches else body
    preamble_lines = [
        line for line in preamble.splitlines() if not line.lstrip().startswith("# ")
    ]
    preamble_text = "\n".join(preamble_lines).strip()
    if preamble_text:
        chunks.extend(_split_long_section("Overview", preamble_text, max_chars))

    for idx, match in enumerate(matches):
        section_title = match.group(1).strip()
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
        section_body = body[start:end].strip()
        if not section_body:
            continue
        chunks.extend(_split_long_section(section_title, section_body, max_chars))

    return chunks


def compute_chunk_hash(doc_title: str, service: str, error_codes: str, content: str) -> str:
    """Compute deterministic SHA-256 digest covering chunk text and key metadata."""
    return sha256_text(f"{doc_title}\n{service}\n{error_codes}\n{content}")


def ingest_documents(
    conn: sqlite3.Connection,
    docs_dir: Path,
    cache: SQLiteCache | None = None,
    embedding_model: str | None = None,
) -> int:
    """Parse, chunk, and insert all Markdown documents under docs_dir into SQLite."""
    ensure_content_hash_column(conn)
    rows_to_insert: list[tuple[str, str, str, str, str, str, str, str, Any]] = []

    for md_path in sorted(docs_dir.rglob("*.md")):
        doc = parse_markdown_document(md_path, base_dir=docs_dir)
        for section_title, content in chunk_markdown_by_section(doc.body):
            content_hash = compute_chunk_hash(
                doc.doc_title, doc.service, doc.error_codes, content
            )
            cached_blob: Any = None
            if cache is not None and embedding_model:
                raw_blob = cache.get_embedding(
                    embedding_model, "RETRIEVAL_DOCUMENT", content_hash
                )
                if raw_blob is not None:
                    cached_blob = sqlite3.Binary(raw_blob)

            rows_to_insert.append(
                (
                    doc.doc_title,
                    doc.doc_type,
                    doc.service,
                    doc.error_codes,
                    section_title,
                    doc.source_path,
                    content,
                    content_hash,
                    cached_blob,
                )
            )

    conn.executemany(
        """
        INSERT INTO knowledge_chunks (
            doc_title,
            doc_type,
            service,
            error_codes,
            section_title,
            source_path,
            content,
            content_hash,
            embedding
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows_to_insert,
    )
    conn.commit()
    return len(rows_to_insert)


def populate_embeddings(
    conn: sqlite3.Connection,
    cfg: Settings = settings,
    client: Any | None = None,
    cache: SQLiteCache | None = None,
    batch_size: int = 32,
    tracker: MetricsTracker | None = None,
) -> dict[str, int]:
    """Populate missing or changed chunk embeddings with local SHA-256 caching."""
    ensure_content_hash_column(conn)
    active_cache = cache or SQLiteCache(cfg.cache_db_path)

    rows = conn.execute(
        """
        SELECT id, doc_title, service, error_codes, content, content_hash, embedding
        FROM knowledge_chunks
        ORDER BY id ASC
        """
    ).fetchall()

    skipped_unchanged = 0
    hydrated_from_cache = 0
    embedded_via_api = 0
    updates: list[tuple[Any, str, int]] = []
    to_embed: list[tuple[int, str, str]] = []

    for row in rows:
        expected_hash = compute_chunk_hash(
            row["doc_title"], row["service"], row["error_codes"], row["content"]
        )
        if row["embedding"] is not None and row["content_hash"] == expected_hash:
            skipped_unchanged += 1
            continue

        t0 = time.perf_counter()
        cached_blob = active_cache.get_embedding(
            cfg.embedding_model, "RETRIEVAL_DOCUMENT", expected_hash
        )
        if cached_blob is not None:
            updates.append((sqlite3.Binary(cached_blob), expected_hash, int(row["id"])))
            hydrated_from_cache += 1
            if tracker is not None:
                tracker.record_call(
                    step="embed_document",
                    model=cfg.embedding_model,
                    input_tokens=0,
                    output_tokens=0,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    cache_hit=True,
                )
            continue

        embed_text = (
            f"Title: {row['doc_title']}\n"
            f"Service: {row['service']}\n"
            f"Error Codes: {row['error_codes']}\n\n"
            f"{row['content']}"
        )
        to_embed.append((int(row["id"]), expected_hash, embed_text))

    if to_embed:
        active_client = client or genai.Client(api_key=cfg.require_api_key())
        for start in range(0, len(to_embed), max(1, batch_size)):
            batch = to_embed[start : start + max(1, batch_size)]
            texts = [item[2] for item in batch]

            t0 = time.perf_counter()
            response = active_client.models.embed_content(
                model=cfg.embedding_model,
                contents=texts,
                config=types.EmbedContentConfig(task_type="RETRIEVAL_DOCUMENT"),
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            embeddings = getattr(response, "embeddings", None) or []
            if len(embeddings) != len(batch):
                raise RuntimeError(
                    f"Embedding batch size mismatch: expected {len(batch)}, got {len(embeddings)}"
                )

            for (row_id, chash, _), emb in zip(batch, embeddings, strict=True):
                blob = np.asarray(emb.values, dtype=np.float32).tobytes()
                active_cache.set_embedding(
                    cfg.embedding_model, "RETRIEVAL_DOCUMENT", chash, blob
                )
                updates.append((sqlite3.Binary(blob), chash, row_id))
                embedded_via_api += 1

            if tracker is not None:
                est_tokens = max(1, sum(len(t) // 4 for t in texts))
                tracker.record_call(
                    step="embed_document_batch",
                    model=cfg.embedding_model,
                    input_tokens=est_tokens,
                    output_tokens=0,
                    latency_ms=elapsed_ms,
                    cache_hit=False,
                )

    if updates:
        conn.executemany(
            "UPDATE knowledge_chunks SET embedding = ?, content_hash = ? WHERE id = ?",
            updates,
        )
        conn.commit()

    return {
        "total": len(rows),
        "skipped_unchanged": skipped_unchanged,
        "hydrated_from_cache": hydrated_from_cache,
        "embedded_via_api": embedded_via_api,
    }


def _main() -> None:
    parser = argparse.ArgumentParser(description="Ingest Markdown runbooks and generate Gemini embeddings.")
    parser.add_argument(
        "--embed",
        action="store_true",
        help="Populate missing/stale float32 Gemini embeddings in knowledge_chunks.",
    )
    parser.add_argument(
        "--reingest",
        action="store_true",
        help="Initialize DB if needed and re-ingest Markdown docs before embedding.",
    )
    args = parser.parse_args()

    conn = get_connection(settings.db_path, readonly=False)
    try:
        init_db(conn)
        if args.reingest:
            inserted = ingest_documents(
                conn,
                settings.docs_dir,
                cache=SQLiteCache(settings.cache_db_path),
                embedding_model=settings.embedding_model,
            )
            print(f"Re-ingested {inserted} chunks.")
        if args.embed:
            stats = populate_embeddings(conn, cfg=settings)
            print("Embedding summary:", ", ".join(f"{k}={v}" for k, v in stats.items()))
        elif not args.reingest:
            parser.print_help()
    finally:
        conn.close()


if __name__ == "__main__":
    _main()
