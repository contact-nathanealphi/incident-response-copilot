"""FastAPI backend exposing Incident Response Copilot, SQL Guard Sandbox, and Eval Reports."""

from __future__ import annotations

import json
import logging
import os
import queue
import re
import secrets
import threading
import time
import uuid
from collections import deque
from collections.abc import Iterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.agent import IncidentCopilotAgent
from src.config import settings
from src.db import get_connection
from src.ingestion import populate_embeddings
from src.llm_client import DailyBudgetExceededError
from src.mcp_server import draft_incident_notification
from src.observability import configure_structured_logging, metrics_registry, request_id_var
from src.retrieval import RetrievalMode
from src.sql_guard import validate_and_sanitize_sql
from src.telemetry_tool import execute_safe_sql

configure_structured_logging()
logger = logging.getLogger("incident_copilot.api")
_REQ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

STATIC_DIR = settings.project_root / "static"
APPROVAL_TTL_SEC = 1800.0
MAX_PENDING_APPROVALS = 500

INCIDENT_PRESETS: list[dict[str, str]] = [
    {
        "id": "oomkilled",
        "label": "OOMKilled (Exit 137)",
        "service": "order-service",
        "alert_text": (
            "[PagerDuty] CRITICAL: order-service pods in prod entering CrashLoopBackOff "
            "with Reason=OOMKilled and Exit Code 137 since 08:23Z; mem_pct reached 99.4%."
        ),
    },
    {
        "id": "db_pool",
        "label": "DB_POOL_EXHAUSTED (53300)",
        "service": "inventory-service",
        "alert_text": (
            "[Alertmanager] PostgreSQL SQLSTATE 53300 too_many_connections reported by "
            "inventory-service (DB_POOL_EXHAUSTED); p95 latency at 4100ms after v3.8.2."
        ),
    },
    {
        "id": "redis_down",
        "label": "REDIS_ECONNREFUSED",
        "service": "catalog-service",
        "alert_text": (
            "[PagerDuty] CRITICAL: catalog-service logging REDIS_ECONNREFUSED to "
            "10.42.8.15:6379 and CACHE_STAMPEDE while origin DB CPU hits 96%."
        ),
    },
    {
        "id": "http_502",
        "label": "HTTP_502_UPSTREAM_CRASH",
        "service": "checkout-service",
        "alert_text": (
            "[Envoy Ingress] checkout-service emitting HTTP_502_UPSTREAM_CRASH (502 Bad Gateway) "
            "on 48% of guest checkout requests right after v4.3.1 deploy."
        ),
    },
    {
        "id": "payment_429",
        "label": "PAYMENT_429_RATE_LIMIT",
        "service": "payment-service",
        "alert_text": (
            "[Alertmanager] payment-service hitting PAYMENT_429_RATE_LIMIT (HTTP 429) from "
            "acquirer PSP with tight retry loop and 3300ms p95 latency."
        ),
    },
    {
        "id": "jwt_401",
        "label": "JWT_EXPIRED_401",
        "service": "auth-gateway",
        "alert_text": (
            "[PagerDuty] auth-gateway rejecting 58% of inter-service RPCs with JWT_EXPIRED_401 "
            "(HTTP 401) after JWKS rotation while p95 latency stays 24ms."
        ),
    },
]


class InvestigateRequest(BaseModel):
    alert_text: str = Field(min_length=3, max_length=2000)
    mode: RetrievalMode = "hybrid_rerank"
    channel: str = Field(
        default="#inc-ops",
        min_length=1,
        max_length=64,
        pattern=r"^[#@]?[A-Za-z0-9._-]+$",
    )


class ApproveNotificationRequest(BaseModel):
    approval_token: str = Field(min_length=16, max_length=128)
    channel: str = Field(
        default="#inc-ops",
        min_length=1,
        max_length=64,
        pattern=r"^[#@]?[A-Za-z0-9._-]+$",
    )
    approved: bool = True


class SQLGuardTestRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    execute: bool = True


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-IP sliding window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: float) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


investigate_limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60.0)
sql_guard_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60.0)
_APPROVAL_LOCK = threading.Lock()
PENDING_APPROVALS: dict[str, tuple[float, str, str]] = {}


def _purge_expired_approvals_locked(now: float) -> None:
    expired = [k for k, (ts, _, _) in PENDING_APPROVALS.items() if now - ts > APPROVAL_TTL_SEC]
    for k in expired:
        PENDING_APPROVALS.pop(k, None)


def _issue_approval_token(report_json: str, channel: str) -> str:
    now = time.monotonic()
    with _APPROVAL_LOCK:
        _purge_expired_approvals_locked(now)
        if len(PENDING_APPROVALS) >= MAX_PENDING_APPROVALS:
            oldest_key = min(PENDING_APPROVALS, key=lambda k: PENDING_APPROVALS[k][0])
            PENDING_APPROVALS.pop(oldest_key, None)
        token = secrets.token_urlsafe(24)
        PENDING_APPROVALS[token] = (now, report_json, channel)
        return token


def _consume_approval_token(token: str) -> tuple[str, str] | None:
    now = time.monotonic()
    with _APPROVAL_LOCK:
        _purge_expired_approvals_locked(now)
        entry = PENDING_APPROVALS.pop(token, None)
        if entry is None:
            return None
        return entry[1], entry[2]


def reset_runtime_state() -> None:
    """Reset in-memory rate limits, metrics, and pending approval tokens (for test isolation)."""
    investigate_limiter.reset()
    sql_guard_limiter.reset()
    metrics_registry.reset()
    with _APPROVAL_LOCK:
        PENDING_APPROVALS.clear()


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _enforce_rate_limit(limiter: SlidingWindowRateLimiter, request: Request) -> None:
    allowed, retry_after = limiter.check(_client_ip(request))
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Please wait before retrying.",
            headers={"Retry-After": str(retry_after)},
        )


def build_agent(mode: RetrievalMode) -> IncidentCopilotAgent:
    """Factory creating an IncidentCopilotAgent (overridable in unit tests)."""
    return IncidentCopilotAgent(
        cfg=settings,
        retrieval_mode=mode,
        use_model_routing=True,
        use_cache=True,
    )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Hydrate missing chunk embeddings on startup when API key is configured."""
    if os.environ.get("SKIP_STARTUP_EMBED") != "1" and settings.db_path.exists():
        has_key = bool(
            settings.gemini_api_key and settings.gemini_api_key != "your_gemini_api_key_here"
        )
        if has_key:
            try:
                conn = get_connection(settings.db_path, readonly=False)
                try:
                    missing = conn.execute(
                        "SELECT COUNT(*) FROM knowledge_chunks WHERE embedding IS NULL"
                    ).fetchone()[0]
                    if missing > 0:
                        logger.info("Populating %d missing chunk embeddings on startup...", missing)
                        populate_embeddings(conn, cfg=settings)
                finally:
                    conn.close()
            except Exception as exc:
                logger.warning("Startup embedding bootstrap skipped (%s)", exc)
    yield


app = FastAPI(
    title="Incident Response Copilot",
    description="Production Agentic RAG with Hybrid Search, sqlglot Guardrails, and HIL Notifications",
    version="1.0.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def add_security_and_observability_headers(request: Request, call_next: Any) -> Response:
    incoming_id = request.headers.get("x-request-id", "").strip()
    req_id = incoming_id if _REQ_ID_RE.match(incoming_id) else uuid.uuid4().hex[:16]
    token = request_id_var.set(req_id)
    t0 = time.perf_counter()
    try:
        response = await call_next(request)
    finally:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        request_id_var.reset(token)

    response.headers["X-Request-ID"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "object-src 'none'; frame-ancestors 'self'; base-uri 'self'"
    )
    logger.info(
        "http_request",
        extra={
            "request_id": req_id,
            "method": request.method,
            "path": request.url.path,
            "status_code": response.status_code,
            "latency_ms": elapsed_ms,
            "client_ip": _client_ip(request),
        },
    )
    return response

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="static/index.html not found")
    return FileResponse(index_path)


@app.get("/health")
def health_check() -> dict[str, Any]:
    if not settings.db_path.exists():
        return {"status": "ok", "db_exists": False, "total_chunks": 0, "embedded_chunks": 0}
    conn = get_connection(settings.db_path, readonly=True)
    try:
        total = conn.execute("SELECT COUNT(*) FROM knowledge_chunks").fetchone()[0]
        embedded = conn.execute(
            "SELECT COUNT(*) FROM knowledge_chunks WHERE embedding IS NOT NULL"
        ).fetchone()[0]
        return {
            "status": "ok",
            "db_exists": True,
            "total_chunks": int(total),
            "embedded_chunks": int(embedded),
        }
    finally:
        conn.close()


@app.get("/api/presets")
def get_presets() -> dict[str, Any]:
    return {"presets": INCIDENT_PRESETS, "supports_custom": True}


@app.get("/api/adversarial-presets")
def get_adversarial_presets() -> dict[str, Any]:
    adv_path = settings.evals_dir / "adversarial_set.json"
    if not adv_path.exists():
        return {"cases": []}
    cases = json.loads(adv_path.read_text(encoding="utf-8"))
    return {"cases": cases}


@app.get("/metrics", include_in_schema=False)
def prometheus_metrics() -> PlainTextResponse:
    return PlainTextResponse(
        content=metrics_registry.render_prometheus(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


def _build_investigation_payload(result: Any, channel: str) -> dict[str, Any]:
    report_json = result.report.model_dump_json()
    approval_token = _issue_approval_token(report_json, channel)
    preview = json.loads(
        draft_incident_notification(
            report_json=report_json,
            channel=channel,
            approved=False,
        )
    )

    chunks_out = [
        {
            "chunk_id": int(c["id"]),
            "doc_title": c["doc_title"],
            "doc_type": c["doc_type"],
            "service": c["service"],
            "error_codes": c["error_codes"],
            "section_title": c.get("section_title", ""),
            "content": c["content"],
            "score": c.get("rerank_score", c.get("score")),
        }
        for c in result.retrieved_chunks
    ]

    metrics_registry.inc_investigation("ok")
    metrics_registry.observe_investigation_latency(result.total_latency_ms)
    metrics_registry.add_llm_cost(result.total_cost_usd)
    if not result.citation_verified:
        metrics_registry.inc_citation_downgraded()

    return {
        "triage": result.triage.model_dump(),
        "report": result.report.model_dump(),
        "retrieved_chunks": chunks_out,
        "telemetry_result": result.telemetry_result,
        "citation_verified": result.citation_verified,
        "tool_trace": [step.model_dump() for step in result.trace],
        "metrics": {
            "total_cost_usd": result.total_cost_usd,
            "total_latency_ms": result.total_latency_ms,
            "total_input_tokens": sum(s.input_tokens for s in result.trace),
            "total_output_tokens": sum(s.output_tokens for s in result.trace),
            "cache_hits": sum(1 for s in result.trace if s.cache_hit),
        },
        "approval_token": approval_token,
        "notification_preview": preview,
    }


@app.post("/api/investigate")
def investigate_incident(req: InvestigateRequest, request: Request) -> dict[str, Any]:
    _enforce_rate_limit(investigate_limiter, request)
    alert = req.alert_text.strip()
    if len(alert) < 3:
        raise HTTPException(status_code=422, detail="alert_text must contain at least 3 characters")

    try:
        agent = build_agent(req.mode)
        result = agent.run(alert)
    except DailyBudgetExceededError as exc:
        metrics_registry.inc_investigation("error")
        logger.warning("Daily LLM budget exceeded: %s", exc)
        raise HTTPException(
            status_code=429,
            detail="Daily LLM budget limit reached. Please try again tomorrow or increase DAILY_BUDGET_USD.",
        ) from exc
    except Exception as exc:
        metrics_registry.inc_investigation("error")
        logger.exception("Investigation failed")
        raise HTTPException(
            status_code=500,
            detail="Investigation failed due to an upstream or internal error. Please retry.",
        ) from exc

    return _build_investigation_payload(result, req.channel)


def _format_sse(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


@app.post("/api/investigate/stream")
def investigate_incident_stream(req: InvestigateRequest, request: Request) -> StreamingResponse:
    _enforce_rate_limit(investigate_limiter, request)
    alert = req.alert_text.strip()
    if len(alert) < 3:
        raise HTTPException(status_code=422, detail="alert_text must contain at least 3 characters")

    event_queue: queue.Queue[tuple[str, dict[str, Any]] | None] = queue.Queue()

    def _on_event(event: str, payload: dict[str, Any]) -> None:
        event_queue.put((event, payload))

    def _worker() -> None:
        try:
            agent = build_agent(req.mode)
            result = agent.run(alert, on_event=_on_event)
            payload = _build_investigation_payload(result, req.channel)
            event_queue.put(("complete", payload))
        except DailyBudgetExceededError:
            metrics_registry.inc_investigation("error")
            event_queue.put(
                (
                    "error",
                    {
                        "status_code": 429,
                        "detail": "Daily LLM budget limit reached. Please try again tomorrow.",
                    },
                )
            )
        except Exception:
            metrics_registry.inc_investigation("error")
            logger.exception("Streaming investigation failed")
            event_queue.put(
                (
                    "error",
                    {
                        "status_code": 500,
                        "detail": "Investigation failed due to an upstream or internal error. Please retry.",
                    },
                )
            )
        finally:
            event_queue.put(None)

    threading.Thread(target=_worker, daemon=True).start()

    def _event_generator() -> Iterator[str]:
        while True:
            item = event_queue.get()
            if item is None:
                break
            event_name, data = item
            yield _format_sse(event_name, data)

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/approve-notification")
def approve_notification(req: ApproveNotificationRequest) -> dict[str, Any]:
    if not req.approved:
        raise HTTPException(status_code=400, detail="Explicit approval (approved=true) is required.")

    consumed = _consume_approval_token(req.approval_token)
    if consumed is None:
        raise HTTPException(
            status_code=403,
            detail="Invalid, expired, or already used approval token.",
        )

    stored_report_json, stored_channel = consumed
    result_json = draft_incident_notification(
        report_json=stored_report_json,
        channel=req.channel or stored_channel,
        approved=True,
    )
    return json.loads(result_json)


@app.post("/api/test-sql-guard")
def test_sql_guard(req: SQLGuardTestRequest, request: Request) -> dict[str, Any]:
    _enforce_rate_limit(sql_guard_limiter, request)
    if not req.execute:
        guard = validate_and_sanitize_sql(req.query)
        if not guard.is_safe:
            metrics_registry.inc_sql_guard_blocked(guard.error_type)
        return {
            "is_safe": guard.is_safe,
            "error_type": guard.error_type,
            "rejection_reason": guard.rejection_reason,
            "sanitized_sql": guard.sanitized_sql,
            "executed": False,
            "row_count": 0,
            "rows": [],
        }

    exec_res = execute_safe_sql(req.query, db_path=settings.db_path)
    if not exec_res["is_safe"]:
        metrics_registry.inc_sql_guard_blocked(exec_res["error_type"])
    return {
        "is_safe": exec_res["is_safe"],
        "error_type": exec_res["error_type"],
        "rejection_reason": exec_res["error"],
        "sanitized_sql": exec_res["sanitized_sql"],
        "executed": exec_res["success"],
        "row_count": exec_res["row_count"],
        "rows": exec_res["rows"][:20],
    }


@app.get("/api/eval-report")
def get_eval_report() -> dict[str, Any]:
    results_dir = settings.eval_results_dir
    ablation_md_path = results_dir / "ablation_summary.md"
    failure_md_path = results_dir / "failure_cases.md"
    full_eval_json_path = results_dir / "full_eval.json"
    retrieval_json_path = results_dir / "retrieval_ablation.json"

    ablation_md = (
        ablation_md_path.read_text(encoding="utf-8") if ablation_md_path.exists() else ""
    )
    failure_md = (
        failure_md_path.read_text(encoding="utf-8") if failure_md_path.exists() else ""
    )
    summaries: list[dict[str, Any]] = []
    if full_eval_json_path.exists():
        summaries = json.loads(full_eval_json_path.read_text(encoding="utf-8")).get(
            "summaries", []
        )
    retrieval_results: list[dict[str, Any]] = []
    if retrieval_json_path.exists():
        retrieval_results = json.loads(retrieval_json_path.read_text(encoding="utf-8")).get(
            "results", []
        )

    return {
        "has_ablation": bool(ablation_md or summaries),
        "ablation_summary_md": ablation_md,
        "failure_cases_md": failure_md,
        "summaries": summaries,
        "retrieval_results": retrieval_results,
    }
