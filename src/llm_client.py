"""Centralized resilient Gemini client wrapper with retry, fallback model, and daily budget guard."""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.cache_and_metrics import extract_usage_tokens
from src.config import Settings, settings

logger = logging.getLogger(__name__)

_TRANSIENT_MARKERS = (
    "429",
    "503",
    "resource_exhausted",
    "unavailable",
    "overloaded",
    "rate limit",
    "deadline exceeded",
    "temporarily unavailable",
)

_BUDGET_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS daily_budget_usage (
    usage_date TEXT PRIMARY KEY,
    total_cost_usd REAL NOT NULL DEFAULT 0.0,
    call_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
"""


class DailyBudgetExceededError(RuntimeError):
    """Raised when accumulated daily LLM spend reaches the configured circuit-breaker limit."""


def _today_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_transient_llm_error(exc: Exception) -> bool:
    """Return True if an exception represents a retryable rate-limit/503/network error."""
    if isinstance(exc, (TimeoutError, ConnectionError)):
        return True
    status_code = getattr(exc, "code", None) or getattr(exc, "status_code", None)
    if status_code in (429, 500, 502, 503, 504):
        return True
    msg = str(exc).lower()
    return any(marker in msg for marker in _TRANSIENT_MARKERS)


class DailyBudgetGuard:
    """Thread-safe SQLite-backed daily USD spend tracker and circuit breaker."""

    def __init__(self, db_path: Path | None = None, daily_limit_usd: float = 5.0) -> None:
        self.db_path = (db_path or settings.cache_db_path).resolve()
        self.daily_limit_usd = daily_limit_usd
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_BUDGET_SCHEMA_SQL)
            conn.commit()
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.execute("PRAGMA busy_timeout=10000")
        conn.row_factory = sqlite3.Row
        return conn

    def get_today_spend(self) -> float:
        """Return total recorded USD spend for the current UTC day."""
        today = _today_utc()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT total_cost_usd FROM daily_budget_usage WHERE usage_date = ?",
                    (today,),
                ).fetchone()
                return float(row["total_cost_usd"]) if row is not None else 0.0
            finally:
                conn.close()

    def check_budget(self) -> None:
        """Raise DailyBudgetExceededError if daily_limit_usd > 0 and today's spend reached it."""
        if self.daily_limit_usd <= 0:
            return
        spent = self.get_today_spend()
        if spent >= self.daily_limit_usd:
            raise DailyBudgetExceededError(
                f"Daily LLM budget circuit breaker tripped: spent ${spent:.4f} "
                f">= limit ${self.daily_limit_usd:.4f} UTC ({_today_utc()})."
            )

    def record_spend(self, cost_usd: float) -> float:
        """Atomically increment today's spend and return the new daily total."""
        today = _today_utc()
        now_iso = _utc_now_iso()
        delta = max(0.0, float(cost_usd))
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO daily_budget_usage (usage_date, total_cost_usd, call_count, updated_at)
                    VALUES (?, ?, 1, ?)
                    ON CONFLICT(usage_date) DO UPDATE SET
                        total_cost_usd = daily_budget_usage.total_cost_usd + excluded.total_cost_usd,
                        call_count = daily_budget_usage.call_count + 1,
                        updated_at = excluded.updated_at
                    """,
                    (today, delta, now_iso),
                )
                conn.commit()
                row = conn.execute(
                    "SELECT total_cost_usd FROM daily_budget_usage WHERE usage_date = ?",
                    (today,),
                ).fetchone()
                return float(row["total_cost_usd"]) if row is not None else delta
            finally:
                conn.close()


def call_genai_with_resilience(
    *,
    client: Any,
    model: str,
    contents: Any,
    config: Any,
    cfg: Settings = settings,
    fallback_model: str | None = None,
    budget_guard: DailyBudgetGuard | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[Any, str]:
    """Invoke Gemini generate_content with exponential backoff, model fallback, and budget guard.

    Returns:
        (response, model_used)
    """
    guard = budget_guard
    if guard is None and cfg.daily_budget_usd > 0:
        guard = DailyBudgetGuard(db_path=cfg.cache_db_path, daily_limit_usd=cfg.daily_budget_usd)

    if guard is not None:
        guard.check_budget()

    candidates: list[str] = [model]
    fb = fallback_model if fallback_model is not None else cfg.fallback_model
    if fb and fb != model:
        candidates.append(fb)

    max_retries = max(1, int(cfg.llm_max_retries))
    base_delay = max(0.0, float(cfg.llm_retry_base_sec))
    last_exc: Exception | None = None

    for candidate_idx, candidate_model in enumerate(candidates):
        for attempt in range(max_retries):
            try:
                response = client.models.generate_content(
                    model=candidate_model,
                    contents=contents,
                    config=config,
                )
                if guard is not None:
                    in_tok, out_tok = extract_usage_tokens(response)
                    cost = cfg.estimate_cost_usd(candidate_model, in_tok, out_tok)
                    guard.record_spend(cost)
                return response, candidate_model
            except Exception as exc:
                last_exc = exc
                if not is_transient_llm_error(exc):
                    raise
                if attempt + 1 < max_retries:
                    delay = min(base_delay * (2**attempt), 16.0)
                    logger.warning(
                        "Transient LLM error on %s (attempt %d/%d): %s; retrying in %.2fs",
                        candidate_model,
                        attempt + 1,
                        max_retries,
                        exc,
                        delay,
                    )
                    if delay > 0:
                        sleep_fn(delay)
                elif candidate_idx + 1 < len(candidates):
                    logger.warning(
                        "Primary model %s exhausted retries (%s); falling back to %s",
                        candidate_model,
                        exc,
                        candidates[candidate_idx + 1],
                    )

    assert last_exc is not None
    raise last_exc
