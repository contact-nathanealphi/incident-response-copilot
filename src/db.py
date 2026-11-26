"""SQLite schema, connection helpers, and FTS5 search utilities."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS knowledge_chunks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_title TEXT NOT NULL,
    doc_type TEXT NOT NULL CHECK (doc_type IN ('runbook', 'postmortem')),
    service TEXT NOT NULL,
    error_codes TEXT NOT NULL,
    section_title TEXT NOT NULL DEFAULT '',
    source_path TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    content_hash TEXT NOT NULL DEFAULT '',
    embedding BLOB
);

CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_service
    ON knowledge_chunks (service);

CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5(
    doc_title,
    service,
    error_codes,
    content,
    content='knowledge_chunks',
    content_rowid='id',
    tokenize='porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS knowledge_chunks_ai AFTER INSERT ON knowledge_chunks BEGIN
    INSERT INTO knowledge_fts(rowid, doc_title, service, error_codes, content)
    VALUES (new.id, new.doc_title, new.service, new.error_codes, new.content);
END;

CREATE TRIGGER IF NOT EXISTS knowledge_chunks_ad AFTER DELETE ON knowledge_chunks BEGIN
    INSERT INTO knowledge_fts(knowledge_fts, rowid, doc_title, service, error_codes, content)
    VALUES ('delete', old.id, old.doc_title, old.service, old.error_codes, old.content);
END;

CREATE TRIGGER IF NOT EXISTS knowledge_chunks_au AFTER UPDATE ON knowledge_chunks BEGIN
    INSERT INTO knowledge_fts(knowledge_fts, rowid, doc_title, service, error_codes, content)
    VALUES ('delete', old.id, old.doc_title, old.service, old.error_codes, old.content);
    INSERT INTO knowledge_fts(rowid, doc_title, service, error_codes, content)
    VALUES (new.id, new.doc_title, new.service, new.error_codes, new.content);
END;

CREATE TABLE IF NOT EXISTS service_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    service TEXT NOT NULL,
    level TEXT NOT NULL CHECK (level IN ('INFO', 'WARN', 'ERROR', 'FATAL')),
    error_code TEXT,
    message TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    host TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_service_logs_service_ts
    ON service_logs (service, timestamp);

CREATE INDEX IF NOT EXISTS idx_service_logs_error_code
    ON service_logs (error_code);

CREATE TABLE IF NOT EXISTS service_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    service TEXT NOT NULL,
    cpu_pct REAL NOT NULL,
    mem_pct REAL NOT NULL,
    p95_latency_ms REAL NOT NULL,
    error_rate_pct REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_service_metrics_service_ts
    ON service_metrics (service, timestamp);

CREATE TABLE IF NOT EXISTS deployments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deploy_id TEXT NOT NULL UNIQUE,
    service TEXT NOT NULL,
    version TEXT NOT NULL,
    deployed_at TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    author TEXT NOT NULL,
    change_summary TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('deployed', 'rolled_back'))
);

CREATE INDEX IF NOT EXISTS idx_deployments_service_ts
    ON deployments (service, deployed_at);
"""


def get_connection(db_path: Path, readonly: bool = False) -> sqlite3.Connection:
    """Open a SQLite connection configured with dict-like Row access."""
    if readonly:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    else:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Initialize all core tables, indexes, FTS5 virtual table, and triggers."""
    conn.executescript(SCHEMA_SQL)
    ensure_content_hash_column(conn)
    conn.commit()


def ensure_content_hash_column(conn: sqlite3.Connection) -> None:
    """Backfill the content_hash column on existing Sprint 1 databases if missing."""
    cols = {
        row[1] if isinstance(row, tuple) else row["name"]
        for row in conn.execute("PRAGMA table_info(knowledge_chunks)").fetchall()
    }
    if "content_hash" not in cols:
        conn.execute(
            "ALTER TABLE knowledge_chunks ADD COLUMN content_hash TEXT NOT NULL DEFAULT ''"
        )
        conn.commit()


def _build_fts_query(query: str, match_all: bool = False) -> str:
    """Convert raw user query text into a safe quoted FTS5 MATCH expression."""
    tokens = list(dict.fromkeys(re.findall(r"[A-Za-z0-9_]+", query)))
    if not tokens:
        return ""
    operator = " AND " if match_all else " OR "
    # Double-quoting neutralizes FTS5 operators and turns underscore tokens into phrases.
    return operator.join(f'"{tok}"' for tok in tokens)


def search_knowledge_fts(
    conn: sqlite3.Connection,
    query: str,
    limit: int = 5,
    service: str | None = None,
    match_all: bool = False,
) -> list[dict[str, Any]]:
    """Run a BM25 keyword search over knowledge_fts joined to knowledge_chunks."""
    if limit <= 0:
        return []

    fts_query = _build_fts_query(query, match_all=match_all)
    if not fts_query:
        return []

    sql = """
        SELECT
            kc.id,
            kc.doc_title,
            kc.doc_type,
            kc.service,
            kc.error_codes,
            kc.section_title,
            kc.source_path,
            kc.content,
            kc.content_hash,
            bm25(knowledge_fts, 2.0, 1.5, 3.0, 1.0) AS score
        FROM knowledge_fts
        JOIN knowledge_chunks kc ON kc.id = knowledge_fts.rowid
        WHERE knowledge_fts MATCH ?
    """
    params: list[Any] = [fts_query]

    if service is not None:
        sql += " AND kc.service = ?"
        params.append(service)

    sql += " ORDER BY score ASC, kc.id ASC LIMIT ?"
    params.append(limit)

    rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows]
