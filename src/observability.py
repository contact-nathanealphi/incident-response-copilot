"""Structured JSON logging, X-Request-ID correlation, and Prometheus text metrics registry."""

from __future__ import annotations

import contextvars
import json
import logging
import threading
from datetime import datetime, timezone
from typing import Any

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")

_LATENCY_BUCKETS_MS: tuple[float, ...] = (
    50.0,
    100.0,
    250.0,
    500.0,
    1000.0,
    2500.0,
    5000.0,
    10000.0,
    30000.0,
)


class JsonLogFormatter(logging.Formatter):
    """Emit single-line JSON logs with UTC timestamp and request_id correlation."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "level": record.levelname,
            "logger": record.name,
            "request_id": getattr(record, "request_id", None) or request_id_var.get("-"),
            "message": record.getMessage(),
        }
        for key in ("method", "path", "status_code", "latency_ms", "client_ip"):
            val = getattr(record, key, None)
            if val is not None:
                payload[key] = val
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def configure_structured_logging(level: int = logging.INFO) -> None:
    """Attach JsonLogFormatter to the incident_copilot logger namespace (idempotent)."""
    root = logging.getLogger("incident_copilot")
    if root.handlers:
        return
    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())
    root.addHandler(handler)
    root.setLevel(level)
    root.propagate = False


class PrometheusMetricsRegistry:
    """Thread-safe in-memory Prometheus text-format metrics registry (zero external deps)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._investigations: dict[str, int] = {"ok": 0, "error": 0}
            self._sql_guard_blocked: dict[str, int] = {"security": 0, "syntax": 0}
            self._citation_downgraded: int = 0
            self._llm_cost_usd: float = 0.0
            self._latency_buckets: list[int] = [0] * (len(_LATENCY_BUCKETS_MS) + 1)
            self._latency_sum: float = 0.0
            self._latency_count: int = 0

    def inc_investigation(self, status: str) -> None:
        key = "ok" if status == "ok" else "error"
        with self._lock:
            self._investigations[key] = self._investigations.get(key, 0) + 1

    def inc_sql_guard_blocked(self, error_type: str) -> None:
        key = error_type if error_type in ("security", "syntax") else "security"
        with self._lock:
            self._sql_guard_blocked[key] = self._sql_guard_blocked.get(key, 0) + 1

    def inc_citation_downgraded(self) -> None:
        with self._lock:
            self._citation_downgraded += 1

    def add_llm_cost(self, cost_usd: float) -> None:
        if cost_usd <= 0:
            return
        with self._lock:
            self._llm_cost_usd += float(cost_usd)

    def observe_investigation_latency(self, latency_ms: float) -> None:
        val = max(0.0, float(latency_ms))
        with self._lock:
            self._latency_sum += val
            self._latency_count += 1
            for idx, bound in enumerate(_LATENCY_BUCKETS_MS):
                if val <= bound:
                    self._latency_buckets[idx] += 1
            self._latency_buckets[-1] += 1

    def render_prometheus(self) -> str:
        """Render all registered counters and histograms in Prometheus exposition format 0.0.4."""
        with self._lock:
            lines: list[str] = [
                "# HELP investigations_total Total incident investigations processed by status.",
                "# TYPE investigations_total counter",
                f'investigations_total{{status="ok"}} {self._investigations["ok"]}',
                f'investigations_total{{status="error"}} {self._investigations["error"]}',
                "",
                "# HELP sql_guard_blocked_total Total SQL queries rejected by sql_guard by error_type.",
                "# TYPE sql_guard_blocked_total counter",
                f'sql_guard_blocked_total{{error_type="security"}} {self._sql_guard_blocked["security"]}',
                f'sql_guard_blocked_total{{error_type="syntax"}} {self._sql_guard_blocked["syntax"]}',
                "",
                "# HELP citation_downgraded_total Total reports downgraded or stripped due to citation verification.",
                "# TYPE citation_downgraded_total counter",
                f"citation_downgraded_total {self._citation_downgraded}",
                "",
                "# HELP llm_cost_usd_total Accumulated estimated LLM spend in USD.",
                "# TYPE llm_cost_usd_total counter",
                f"llm_cost_usd_total {self._llm_cost_usd:.6f}",
                "",
                "# HELP investigation_latency_ms End-to-end investigation latency in milliseconds.",
                "# TYPE investigation_latency_ms histogram",
            ]
            for idx, bound in enumerate(_LATENCY_BUCKETS_MS):
                lines.append(
                    f'investigation_latency_ms_bucket{{le="{bound:g}"}} {self._latency_buckets[idx]}'
                )
            lines.append(f'investigation_latency_ms_bucket{{le="+Inf"}} {self._latency_buckets[-1]}')
            lines.append(f"investigation_latency_ms_sum {self._latency_sum:.2f}")
            lines.append(f"investigation_latency_ms_count {self._latency_count}")
            lines.append("")
            return "\n".join(lines)


metrics_registry = PrometheusMetricsRegistry()
