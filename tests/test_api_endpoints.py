"""FastAPI endpoint tests using TestClient with mocked LLM agent (0 API tokens)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ["SKIP_STARTUP_EMBED"] = "1"

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import main as app_main  # noqa: E402
from src.agent import IncidentCopilotAgent  # noqa: E402
from src.config import settings  # noqa: E402
from src.schemas import Citation, IncidentReport, TriageResult  # noqa: E402

client = TestClient(app_main.app)


@pytest.fixture(autouse=True)
def _reset_app_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SKIP_STARTUP_EMBED", "1")
    app_main.reset_runtime_state()


def test_index_health_security_headers_and_zero_innerhtml() -> None:
    root_res = client.get("/")
    assert root_res.status_code == 200
    assert "Incident Response Copilot" in root_res.text
    assert root_res.headers.get("x-content-type-options") == "nosniff"
    assert root_res.headers.get("x-frame-options") == "SAMEORIGIN"

    html_text = (settings.project_root / "static" / "index.html").read_text(encoding="utf-8")
    assert ".innerHTML" not in html_text

    health_res = client.get("/health")
    assert health_res.status_code == 200
    assert health_res.json()["status"] == "ok"

    presets_res = client.get("/api/presets")
    assert presets_res.status_code == 200
    presets = presets_res.json()["presets"]
    assert len(presets) == 6
    assert any(p["id"] == "oomkilled" for p in presets)

    adv_res = client.get("/api/adversarial-presets")
    assert adv_res.status_code == 200
    assert len(adv_res.json()["cases"]) == 15


def test_sql_guard_sandbox_endpoint() -> None:
    blocked = client.post(
        "/api/test-sql-guard",
        json={"query": "SELECT * FROM knowledge_chunks LIMIT 5", "execute": True},
    )
    assert blocked.status_code == 200
    assert blocked.json()["is_safe"] is False
    assert blocked.json()["error_type"] == "security"

    allowed = client.post(
        "/api/test-sql-guard",
        json={
            "query": "SELECT deploy_id, service, version FROM deployments WHERE service='order-service' LIMIT 5",
            "execute": True,
        },
    )
    assert allowed.status_code == 200
    body = allowed.json()
    assert body["is_safe"] is True
    assert body["executed"] is True
    assert body["row_count"] >= 1


def test_investigate_and_approve_notification_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    sample_chunks = [
        {
            "id": 1,
            "doc_title": "Runbook: OOMKilled (Exit Code 137) Emergency Triage & Rollback",
            "doc_type": "runbook",
            "service": "order-service",
            "error_codes": "OOMKilled, EXIT_137",
            "section_title": "Emergency Rollback Procedure",
            "content": "Execute kubectl rollout undo deployment/order-service -n prod.",
            "score": 0.95,
        }
    ]

    def fake_build_agent(mode: str) -> IncidentCopilotAgent:
        return IncidentCopilotAgent(
            retrieval_mode=mode,  # type: ignore[arg-type]
            use_cache=False,
            triage_fn=lambda _alert: TriageResult(
                service="order-service",
                error_code="OOMKilled",
                severity="P1",
                needs_sql=True,
                needs_runbook=True,
            ),
            retrieve_fn=lambda _q, _m, _k: sample_chunks,
            telemetry_fn=lambda _q: {
                "success": True,
                "sanitized_sql": "SELECT deploy_id, version FROM deployments LIMIT 50",
                "rows": [{"deploy_id": "dep-ord-20261110-01", "version": "v2.14.0"}],
                "row_count": 1,
            },
            synthesize_fn=lambda _a, _t, chunks, _tel: IncidentReport(
                incident_summary="order-service OOMKilled after v2.14.0.",
                root_cause="Unbounded PDF invoice cache.",
                correlated_deployment="dep-ord-20261110-01 (v2.14.0)",
                remediation_steps=["kubectl rollout undo deployment/order-service -n prod"],
                citations=[
                    Citation(
                        doc_title=chunks[0]["doc_title"],
                        chunk_id=chunks[0]["id"],
                        quoted_snippet="Execute kubectl rollout undo deployment/order-service -n prod.",
                    )
                ],
                confidence="high",
                recommended_action="Roll back v2.14.0.",
            ),
        )

    monkeypatch.setattr(app_main, "build_agent", fake_build_agent)

    inv_res = client.post(
        "/api/investigate",
        json={
            "alert_text": "order-service pods OOMKilled Exit Code 137",
            "mode": "hybrid_rerank",
            "channel": "#inc-ops",
        },
    )
    assert inv_res.status_code == 200
    data = inv_res.json()
    assert data["citation_verified"] is True
    assert data["triage"]["service"] == "order-service"
    assert len(data["tool_trace"]) == 4
    assert data["notification_preview"]["approved"] is False
    assert data["notification_preview"]["dispatched"] is False
    token = data["approval_token"]
    assert isinstance(token, str) and len(token) >= 16

    forged = client.post(
        "/api/approve-notification",
        json={"approval_token": "forged-token-1234567890", "channel": "#inc-ops", "approved": True},
    )
    assert forged.status_code == 403

    app_res = client.post(
        "/api/approve-notification",
        json={"approval_token": token, "channel": "#inc-ops", "approved": True},
    )
    assert app_res.status_code == 200
    assert app_res.json()["approved"] is True
    assert app_res.json()["dispatched"] is True

    replay = client.post(
        "/api/approve-notification",
        json={"approval_token": token, "channel": "#inc-ops", "approved": True},
    )
    assert replay.status_code == 403


def test_investigate_input_limits_sanitized_500_and_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    oversized = client.post(
        "/api/investigate",
        json={"alert_text": "x" * 2001, "mode": "hybrid"},
    )
    assert oversized.status_code == 422

    def failing_agent(_mode: str) -> IncidentCopilotAgent:
        raise RuntimeError("secret-internal-stack-token-xyz")

    monkeypatch.setattr(app_main, "build_agent", failing_agent)
    err_res = client.post(
        "/api/investigate",
        json={"alert_text": "order-service crashed with OOMKilled", "mode": "hybrid"},
    )
    assert err_res.status_code == 500
    assert "secret-internal-stack-token-xyz" not in err_res.text

    # Trigger 429 rate limit after 10 requests in 60s window (1 already sent above).
    for _ in range(9):
        r = client.post(
            "/api/investigate",
            json={"alert_text": "order-service crashed with OOMKilled", "mode": "hybrid"},
        )
        assert r.status_code == 500
    limited = client.post(
        "/api/investigate",
        json={"alert_text": "order-service crashed with OOMKilled", "mode": "hybrid"},
    )
    assert limited.status_code == 429
    assert "retry-after" in limited.headers


def test_eval_report_endpoint() -> None:
    res = client.get("/api/eval-report")
    assert res.status_code == 200
    body = res.json()
    assert "has_ablation" in body
    assert "summaries" in body
