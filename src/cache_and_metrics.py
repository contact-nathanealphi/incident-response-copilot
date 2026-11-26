"""Local SQLite response/embedding cache, LLM cost/latency metrics, and optional context caching."""

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from google.genai import types

from src.config import Settings, settings

CACHE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS embedding_cache (
    cache_key TEXT PRIMARY KEY,
    model TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    embedding BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS response_cache (
    cache_key TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    model TEXT NOT NULL,
    response_text TEXT NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
"""


def sha256_text(text: str) -> str:
    """Return the lowercase SHA-256 hex digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def extract_usage_tokens(response: Any) -> tuple[int, int]:
    """Safely extract (input_tokens, output_tokens) from a google-genai response."""
    usage = getattr(response, "usage_metadata", None)
    if usage is None:
        return 0, 0
    in_tok = getattr(usage, "prompt_token_count", None) or 0
    out_tok = getattr(usage, "candidates_token_count", None) or 0
    return int(in_tok), int(out_tok)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SQLiteCache:
    """Persistent SQLite cache for embeddings and LLM structured responses."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = (db_path or settings.cache_db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(CACHE_SCHEMA_SQL)
            conn.commit()
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.execute("PRAGMA busy_timeout=10000")
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _embedding_key(model: str, task_type: str, content_hash: str) -> str:
        return sha256_text(f"{model}::{task_type}::{content_hash}")

    @staticmethod
    def _response_key(namespace: str, model: str, prompt_key: str) -> str:
        return sha256_text(f"{namespace}::{model}::{prompt_key}")

    def get_embedding(self, model: str, task_type: str, content_hash: str) -> bytes | None:
        """Return cached float32 embedding bytes if present."""
        key = self._embedding_key(model, task_type, content_hash)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT embedding FROM embedding_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
            return bytes(row["embedding"]) if row is not None else None
        finally:
            conn.close()

    def set_embedding(
        self,
        model: str,
        task_type: str,
        content_hash: str,
        embedding: bytes,
    ) -> None:
        """Store or update float32 embedding bytes in the local cache."""
        key = self._embedding_key(model, task_type, content_hash)
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO embedding_cache (cache_key, model, content_hash, embedding, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    embedding = excluded.embedding,
                    created_at = excluded.created_at
                """,
                (key, model, content_hash, sqlite3.Binary(embedding), _utc_now_iso()),
            )
            conn.commit()
        finally:
            conn.close()

    def get_response(self, namespace: str, model: str, prompt_key: str) -> dict[str, Any] | None:
        """Return cached response payload dict if present."""
        key = self._response_key(namespace, model, prompt_key)
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT response_text, input_tokens, output_tokens, created_at
                FROM response_cache
                WHERE cache_key = ?
                """,
                (key,),
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def set_response(
        self,
        namespace: str,
        model: str,
        prompt_key: str,
        response_text: str,
        input_tokens: int = 0,
        output_tokens: int = 0,
    ) -> None:
        """Store or update an LLM response string and its token counts."""
        key = self._response_key(namespace, model, prompt_key)
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO response_cache (
                    cache_key, namespace, model, response_text,
                    input_tokens, output_tokens, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    response_text = excluded.response_text,
                    input_tokens = excluded.input_tokens,
                    output_tokens = excluded.output_tokens,
                    created_at = excluded.created_at
                """,
                (
                    key,
                    namespace,
                    model,
                    response_text,
                    int(input_tokens),
                    int(output_tokens),
                    _utc_now_iso(),
                ),
            )
            conn.commit()
        finally:
            conn.close()


@dataclass(frozen=True)
class LLMCallMetric:
    """Telemetry recorded for a single LLM or embedding step."""

    step: str
    model: str
    input_tokens: int
    output_tokens: int
    estimated_cost_usd: float
    latency_ms: float
    cache_hit: bool
    success: bool = True
    error: str | None = None


@dataclass
class MetricsTracker:
    """Accumulates LLM token/cost/latency metrics and optionally emits to Langfuse."""

    cfg: Settings = field(default_factory=lambda: settings)
    calls: list[LLMCallMetric] = field(default_factory=list)
    _langfuse_client: Any = field(default=None, init=False, repr=False)
    _langfuse_initialized: bool = field(default=False, init=False, repr=False)

    def record(self, metric: LLMCallMetric) -> None:
        """Append a call metric and emit to Langfuse if configured."""
        self.calls.append(metric)
        self._emit_langfuse(metric)

    def record_call(
        self,
        *,
        step: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
        latency_ms: float,
        cache_hit: bool,
        success: bool = True,
        error: str | None = None,
    ) -> LLMCallMetric:
        """Construct, record, and return an LLMCallMetric using configured pricing."""
        cost = 0.0 if cache_hit else self.cfg.estimate_cost_usd(model, input_tokens, output_tokens)
        metric = LLMCallMetric(
            step=step,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            estimated_cost_usd=cost,
            latency_ms=latency_ms,
            cache_hit=cache_hit,
            success=success,
            error=error,
        )
        self.record(metric)
        return metric

    @property
    def total_input_tokens(self) -> int:
        return sum(c.input_tokens for c in self.calls)

    @property
    def total_output_tokens(self) -> int:
        return sum(c.output_tokens for c in self.calls)

    @property
    def total_cost_usd(self) -> float:
        return sum(c.estimated_cost_usd for c in self.calls)

    @property
    def total_latency_ms(self) -> float:
        return sum(c.latency_ms for c in self.calls)

    @property
    def cache_hits(self) -> int:
        return sum(1 for c in self.calls if c.cache_hit)

    def _get_langfuse(self) -> Any | None:
        if self._langfuse_initialized:
            return self._langfuse_client
        self._langfuse_initialized = True
        if not (self.cfg.langfuse_public_key and self.cfg.langfuse_secret_key):
            return None
        try:
            from langfuse import Langfuse

            self._langfuse_client = Langfuse(
                public_key=self.cfg.langfuse_public_key,
                secret_key=self.cfg.langfuse_secret_key,
                host=self.cfg.langfuse_host,
            )
        except Exception:
            self._langfuse_client = None
        return self._langfuse_client

    def _emit_langfuse(self, metric: LLMCallMetric) -> None:
        client = self._get_langfuse()
        if client is None:
            return
        try:
            trace = client.trace(name=f"incident_copilot.{metric.step}")
            trace.generation(
                name=metric.step,
                model=metric.model,
                usage={
                    "input": metric.input_tokens,
                    "output": metric.output_tokens,
                    "total": metric.input_tokens + metric.output_tokens,
                },
                metadata={
                    "estimated_cost_usd": metric.estimated_cost_usd,
                    "latency_ms": metric.latency_ms,
                    "cache_hit": metric.cache_hit,
                    "success": metric.success,
                    "error": metric.error,
                },
            )
        except Exception:
            # Observability export must never break incident response execution.
            return


class ContextCacheManager:
    """Best-effort Gemini Context Caching wrapper with safe threshold fallback."""

    def __init__(self) -> None:
        self._cache_names: dict[tuple[str, str], str] = {}

    def get_or_create_corpus_cache(
        self,
        client: Any,
        model: str,
        system_instruction: str,
        corpus_text: str,
        min_estimated_tokens: int = 4096,
        ttl: str = "3600s",
    ) -> str | None:
        """Create or reuse a Gemini cached context if corpus meets minimum token threshold."""
        estimated_tokens = len(system_instruction + corpus_text) // 4
        if estimated_tokens < min_estimated_tokens or client is None:
            return None

        digest = sha256_text(f"{system_instruction}\n{corpus_text}")
        key = (model, digest)
        if key in self._cache_names:
            return self._cache_names[key]

        try:
            cached = client.caches.create(
                model=model,
                config=types.CreateCachedContentConfig(
                    system_instruction=system_instruction,
                    contents=[corpus_text],
                    ttl=ttl,
                ),
            )
            name = getattr(cached, "name", None)
            if isinstance(name, str) and name:
                self._cache_names[key] = name
                return name
        except Exception:
            return None
        return None
