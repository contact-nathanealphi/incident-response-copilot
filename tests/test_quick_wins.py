"""Unit tests for Quick Wins: typed telemetry tools, parallel execution, resilience, SSE, and /metrics."""

from __future__ import annotations

import json
import logging
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import main as app_main  # noqa: E402
from src.agent import IncidentCopilotAgent  # noqa: E402
from src.config import load_settings  # noqa: E402
from src.llm_client import (  # noqa: E402
    DailyBudgetExceededError,
    DailyBudgetGuard,
    call_genai_with_resilience,
)
from src.mcp_server import (  # noqa: E402
    get_error_log_summary as mcp_get_error_log_summary,
    get_metric_anomalies as mcp_get_metric_anomalies,
    get_recent_deployments as mcp_get_recent_deployments,
)
from src.observability import JsonLogFormatter, request_id_var  # noqa: E402
from src.schemas import Citation, IncidentReport, TriageResult  # noqa: E402
from src.telemetry_tool import (  # noqa: E402
    collect_service_telemetry,
    get_error_log_summary,
    get_metric_anomalies,
    get_recent_deployments,
)

CORE_SCENARIOS = [
    ("order-service", "OOMKilled"),
    ("inventory-service", "DB_POOL_EXHAUSTED"),
    ("catalog-service", "REDIS_ECONNREFUSED"),
    ("checkout-service", "HTTP_502_UPSTREAM_CRASH"),
    ("payment-service", "PAYMENT_429_RATE_LIMIT"),
    ("auth-gateway", "JWT_EXPIRED_401"),
]


@pytest.mark.parametrize("service,error_code", CORE_SCENARIOS)
def test_typed_telemetry_tools_succeed_across_all_core_services(
    service: str, error_code: str
) -> None:
    res = collect_service_telemetry(service=service, error_code=error_code, window_min=30)
    assert res["success"] is True
    assert res["is_safe"] is True
    assert res["mode"] == "typed_tools"
    assert res["row_count"] > 0
    assert len(res["error_logs"]) >= 1
    assert res["metric_peak"] is not None


def test_typed_telemetry_tools_block_sql_injection_via_parameterization() -> None:
    evil_service = "order-service' OR '1'='1; DROP TABLE deployments; --"
    deploys = get_recent_deployments(service=evil_service, window_min=30)
    errors = get_error_log_summary(service=evil_service)
    metrics = get_metric_anomalies(service=evil_service)

    assert deploys["success"] is True and deploys["row_count"] == 0
    assert errors["success"] is True and errors["row_count"] == 0
    assert metrics["success"] is True and metrics["row_count"] == 0


def test_mcp_typed_telemetry_wrappers_return_valid_json() -> None:
    d = json.loads(mcp_get_recent_deployments("order-service", 30, "OOMKilled"))
    e = json.loads(mcp_get_error_log_summary("order-service", "OOMKilled"))
    m = json.loads(mcp_get_metric_anomalies("order-service"))
    assert d["success"] is True
    assert e["success"] is True and e["row_count"] >= 1
    assert m["success"] is True and m["peak_summary"] is not None


def test_agent_executes_retrieval_and_telemetry_in_parallel() -> None:
    def fake_triage(_alert: str) -> TriageResult:
        return TriageResult(
            service="order-service",
            error_code="OOMKilled",
            severity="P1",
            needs_sql=True,
            needs_runbook=True,
        )

    def slow_retrieve(_q: str, _m: str, _k: int) -> list[dict[str, Any]]:
        time.sleep(0.12)
        return [
            {
                "id": 1,
                "doc_title": "Runbook: OOMKilled",
                "doc_type": "runbook",
                "service": "order-service",
                "error_codes": "OOMKilled",
                "section_title": "Triage",
                "content": "Order service pods hit Exit Code 137 OOMKilled due to memory leak.",
                "score": 0.95,
            }
        ]

    def slow_telemetry(_q: str) -> dict[str, Any]:
        time.sleep(0.12)
        return {"success": True, "rows": [{"deploy_id": "dep-1"}], "row_count": 1}

    def fake_synth(
        _alert: str, _triage: TriageResult, chunks: list[dict[str, Any]], _tel: Any
    ) -> IncidentReport:
        return IncidentReport(
            status="resolved_with_evidence",
            incident_summary="OOMKilled in order-service",
            root_cause="Memory leak",
            remediation_steps=["Rollback deployment"],
            recommended_action="Rollback",
            confidence="high",
            citations=[
                Citation(
                    chunk_id=chunks[0]["id"],
                    doc_title=chunks[0]["doc_title"],
                    quoted_snippet="Order service pods hit Exit Code 137 OOMKilled",
                )
            ],
        )

    events: list[str] = []
    agent = IncidentCopilotAgent(
        use_cache=False,
        triage_fn=fake_triage,
        retrieve_fn=slow_retrieve,
        telemetry_fn=slow_telemetry,
        synthesize_fn=fake_synth,
    )
    t0 = time.perf_counter()
    res = agent.run("order-service OOMKilled", on_event=lambda ev, _p: events.append(ev))
    elapsed = time.perf_counter() - t0

    assert res.citation_verified is True
    # Two 120ms tasks in parallel should finish well under 220ms sequential sum.
    assert elapsed < 0.21
    assert "triage" in events
    assert "retrieval" in events
    assert "telemetry" in events
    assert "synthesis" in events


def test_llm_resilience_retries_and_falls_back_to_secondary_model(tmp_path: Path) -> None:
    calls: list[str] = []

    class FakeModels:
        def generate_content(self, *, model: str, contents: Any, config: Any) -> Any:
            calls.append(model)
            if model == "primary-model":
                raise RuntimeError("503 UNAVAILABLE: overloaded")
            return SimpleNamespace(
                text='{"ok": true}',
                usage_metadata=SimpleNamespace(prompt_token_count=100, candidates_token_count=50),
            )

    fake_client = SimpleNamespace(models=FakeModels())
    cfg = load_settings(load_env_file=False)
    guard = DailyBudgetGuard(db_path=tmp_path / "budget.db", daily_limit_usd=10.0)

    resp, used_model = call_genai_with_resilience(
        client=fake_client,
        model="primary-model",
        contents="hello",
        config={},
        cfg=cfg,
        fallback_model="backup-model",
        budget_guard=guard,
        sleep_fn=lambda _sec: None,
    )
    assert used_model == "backup-model"
    assert resp.text == '{"ok": true}'
    assert calls.count("primary-model") == cfg.llm_max_retries
    assert calls[-1] == "backup-model"
    assert guard.get_today_spend() > 0.0


def test_daily_budget_circuit_breaker_trips(tmp_path: Path) -> None:
    guard = DailyBudgetGuard(db_path=tmp_path / "budget.db", daily_limit_usd=0.05)
    guard.record_spend(0.06)
    with pytest.raises(DailyBudgetExceededError):
        guard.check_budget()


def test_sse_stream_metrics_csp_and_request_id(monkeypatch: pytest.MonkeyPatch) -> None:
    app_main.reset_runtime_state()

    def fake_build_agent(_mode: str) -> IncidentCopilotAgent:
        return IncidentCopilotAgent(
            use_cache=False,
            triage_fn=lambda _a: TriageResult(
                service="order-service",
                error_code="OOMKilled",
                severity="P1",
                needs_sql=True,
                needs_runbook=True,
            ),
            retrieve_fn=lambda _q, _m, _k: [
                {
                    "id": 7,
                    "doc_title": "Runbook: OOMKilled",
                    "doc_type": "runbook",
                    "service": "order-service",
                    "error_codes": "OOMKilled",
                    "section_title": "Mitigation",
                    "content": "Rollback v2.14.3 immediately when Exit Code 137 occurs.",
                    "score": 0.99,
                }
            ],
            telemetry_fn=lambda _q: {
                "success": True,
                "mode": "typed_tools",
                "rows": [{"deploy_id": "dep-101"}],
                "row_count": 1,
            },
            synthesize_fn=lambda _a, _t, chunks, _tel: IncidentReport(
                status="resolved_with_evidence",
                incident_summary="OOMKilled alert",
                root_cause="Memory leak in v2.14.3",
                correlated_deployment="dep-101",
                remediation_steps=["Rollback v2.14.3"],
                recommended_action="Rollback",
                confidence="high",
                citations=[
                    Citation(
                        chunk_id=chunks[0]["id"],
                        doc_title=chunks[0]["doc_title"],
                        quoted_snippet="Rollback v2.14.3 immediately when Exit Code 137 occurs.",
                    )
                ],
            ),
        )

    monkeypatch.setattr(app_main, "build_agent", fake_build_agent)
    client = TestClient(app_main.app)

    # 1. Strict CSP & no Tailwind CDN in index.html
    index_res = client.get("/", headers={"X-Request-ID": "req-test-123"})
    assert index_res.status_code == 200
    assert index_res.headers["X-Request-ID"] == "req-test-123"
    assert "script-src 'self'" in index_res.headers["Content-Security-Policy"]
    assert "cdn.tailwindcss.com" not in index_res.text

    # 2. SSE streaming endpoint
    stream_res = client.post(
        "/api/investigate/stream",
        json={"alert_text": "order-service OOMKilled Exit 137", "mode": "hybrid_rerank"},
    )
    assert stream_res.status_code == 200
    assert "text/event-stream" in stream_res.headers["content-type"]
    body = stream_res.text
    assert "event: triage" in body
    assert "event: retrieval" in body
    assert "event: telemetry" in body
    assert "event: synthesis" in body
    assert "event: complete" in body

    # 3. Trigger a SQL guard block so sql_guard_blocked_total increments
    guard_res = client.post(
        "/api/test-sql-guard",
        json={"query": "DROP TABLE service_logs", "execute": False},
    )
    assert guard_res.status_code == 200
    assert guard_res.json()["is_safe"] is False

    # 4. Prometheus /metrics endpoint
    metrics_res = client.get("/metrics")
    assert metrics_res.status_code == 200
    metrics_text = metrics_res.text
    assert 'investigations_total{status="ok"} 1' in metrics_text
    assert 'sql_guard_blocked_total{error_type="security"} 1' in metrics_text
    assert "investigation_latency_ms_count 1" in metrics_text
    assert "llm_cost_usd_total" in metrics_text


def test_json_log_formatter_includes_request_id() -> None:
    formatter = JsonLogFormatter()
    tok = request_id_var.set("req-abc-999")
    try:
        record = logging.LogRecord(
            name="incident_copilot.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="hello structured",
            args=(),
            exc_info=None,
        )
        parsed = json.loads(formatter.format(record))
        assert parsed["request_id"] == "req-abc-999"
        assert parsed["message"] == "hello structured"
        assert parsed["level"] == "INFO"
    finally:
        request_id_var.reset(tok)
