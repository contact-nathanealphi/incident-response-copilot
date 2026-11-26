"""MCP server exposing runbook search, guarded SQL telemetry, and HIL notifications."""

from __future__ import annotations

import json
import urllib.request
from typing import Any

from mcp.server.mcpserver import MCPServer

from src import telemetry_tool
from src.cache_and_metrics import SQLiteCache
from src.config import settings
from src.retrieval import VALID_MODES, retrieve
from src.schemas import IncidentReport

mcp = MCPServer("incident-response-copilot")


def _post_webhook(url: str, payload: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return {"status_code": resp.status, "body": resp.read().decode("utf-8", errors="replace")}


@mcp.tool()
def search_runbooks(query: str, mode: str = "hybrid_rerank") -> str:
    """Search incident runbooks and postmortems using dense, hybrid, or hybrid_rerank."""
    if mode not in VALID_MODES:
        return json.dumps(
            {
                "success": False,
                "error": f"Invalid retrieval mode '{mode}'. Expected {sorted(VALID_MODES)}.",
                "results": [],
            },
            indent=2,
        )
    try:
        cache = SQLiteCache(settings.cache_db_path)
        hits = retrieve(query=query, mode=mode, top_k=5, cfg=settings, cache=cache)  # type: ignore[arg-type]
        compact = [
            {
                "chunk_id": h["id"],
                "doc_title": h["doc_title"],
                "doc_type": h["doc_type"],
                "service": h["service"],
                "error_codes": h["error_codes"],
                "section_title": h["section_title"],
                "content": h["content"],
                "score": h.get("rerank_score", h.get("score")),
            }
            for h in hits
        ]
        return json.dumps({"success": True, "mode": mode, "results": compact}, indent=2)
    except Exception as exc:
        return json.dumps({"success": False, "error": str(exc), "results": []}, indent=2)


@mcp.tool()
def query_telemetry(question: str) -> str:
    """Query logs, metrics, and deployments via sqlglot-guarded read-only Text-to-SQL (ad-hoc fallback)."""
    cache = SQLiteCache(settings.cache_db_path)
    result = telemetry_tool.query_telemetry(question=question, cfg=settings, cache=cache)
    return json.dumps(result, indent=2)


@mcp.tool()
def get_recent_deployments(service: str, window_min: int = 30, error_code: str = "") -> str:
    """Deterministically fetch recent deployments for a service using parameterized read-only SQL."""
    result = telemetry_tool.get_recent_deployments(
        service=service,
        window_min=window_min,
        error_code=error_code or None,
        db_path=settings.db_path,
    )
    return json.dumps(result, indent=2)


@mcp.tool()
def get_error_log_summary(service: str, error_code: str = "") -> str:
    """Deterministically summarize ERROR/FATAL logs and recent samples for a service."""
    result = telemetry_tool.get_error_log_summary(
        service=service,
        error_code=error_code or None,
        db_path=settings.db_path,
    )
    return json.dumps(result, indent=2)


@mcp.tool()
def get_metric_anomalies(service: str) -> str:
    """Deterministically fetch peak and anomalous service metrics (CPU, memory, latency, error rate)."""
    result = telemetry_tool.get_metric_anomalies(
        service=service,
        db_path=settings.db_path,
    )
    return json.dumps(result, indent=2)


@mcp.tool()
def draft_incident_notification(
    report_json: str,
    channel: str,
    approved: bool = False,
) -> str:
    """Draft or dispatch an incident webhook notification with human-in-the-loop approval."""
    report = IncidentReport.model_validate_json(report_json)
    payload: dict[str, Any] = {
        "channel": channel,
        "status": report.status,
        "confidence": report.confidence,
        "summary": report.incident_summary,
        "root_cause": report.root_cause,
        "correlated_deployment": report.correlated_deployment,
        "recommended_action": report.recommended_action,
        "remediation_steps": report.remediation_steps,
        "citations": [c.model_dump() for c in report.citations],
    }

    if not approved:
        return json.dumps(
            {
                "approved": False,
                "dispatched": False,
                "requires_approval": True,
                "mode": "preview",
                "channel": channel,
                "payload": payload,
            },
            indent=2,
        )

    webhook_url = settings.incident_webhook_url
    if webhook_url:
        delivery = _post_webhook(webhook_url, payload)
        return json.dumps(
            {
                "approved": True,
                "dispatched": True,
                "mode": "webhook",
                "channel": channel,
                "delivery": delivery,
                "payload": payload,
            },
            indent=2,
        )

    return json.dumps(
        {
            "approved": True,
            "dispatched": True,
            "mode": "mock_log",
            "channel": channel,
            "payload": payload,
        },
        indent=2,
    )


if __name__ == "__main__":
    mcp.run()
