"""CLI runner for testing single-incident triage, tool traces, and structured reports."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.agent import IncidentCopilotAgent  # noqa: E402
from src.config import settings  # noqa: E402
from src.mcp_server import draft_incident_notification  # noqa: E402


def _load_case_alert(case_id: str) -> str:
    golden_path = settings.evals_dir / "golden_set.json"
    cases = json.loads(golden_path.read_text(encoding="utf-8"))
    for item in cases:
        if item["id"] == case_id:
            return str(item["alert_text"])
    raise ValueError(f"Case ID '{case_id}' not found in {golden_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Incident Response Copilot on a single alert.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--alert", type=str, help="Raw incident alert or log message.")
    group.add_argument("--case-id", type=str, help="Golden set ID (e.g. GS-001).")
    parser.add_argument(
        "--mode",
        choices=("dense", "hybrid", "hybrid_rerank"),
        default="hybrid_rerank",
        help="Retrieval mode (default: hybrid_rerank).",
    )
    parser.add_argument(
        "--channel",
        type=str,
        default=None,
        help="Optional notification channel (e.g. '#inc-ops') to preview/send webhook.",
    )
    parser.add_argument(
        "--approve-webhook",
        action="store_true",
        help="Approve dispatching notification webhook when --channel is set.",
    )
    parser.add_argument("--no-cache", action="store_true", help="Disable SQLite response cache.")
    parser.add_argument("--no-routing", action="store_true", help="Use synthesis model for all LLM calls.")
    args = parser.parse_args()

    alert_text = _load_case_alert(args.case_id) if args.case_id else args.alert
    agent = IncidentCopilotAgent(
        cfg=settings,
        retrieval_mode=args.mode,
        use_model_routing=not args.no_routing,
        use_cache=not args.no_cache,
    )
    result = agent.run(alert_text)

    print("=== TRIAGE ===")
    print(result.triage.model_dump_json(indent=2))

    print("\n=== EXECUTION TRACE ===")
    for idx, step in enumerate(result.trace, start=1):
        status_label = "OK" if step.success else f"ERR ({step.error})"
        print(
            f"{idx}. {step.step_name:<18} | model/tool={step.tool_or_model:<24} | "
            f"{step.latency_ms:>7.1f} ms | tokens={step.input_tokens}/{step.output_tokens} | "
            f"cost=${step.estimated_cost_usd:.6f} | cache={step.cache_hit} | {status_label}"
        )

    print(
        f"\nSummary: citation_verified={result.citation_verified}, "
        f"total_latency_ms={result.total_latency_ms:.1f}, "
        f"total_cost_usd=${result.total_cost_usd:.6f}"
    )

    print("\n=== INCIDENT REPORT (JSON) ===")
    report_json = result.report.model_dump_json(indent=2)
    print(report_json)

    if args.channel:
        print("\n=== NOTIFICATION (HIL GATE) ===")
        print(
            draft_incident_notification(
                report_json=report_json,
                channel=args.channel,
                approved=args.approve_webhook,
            )
        )


if __name__ == "__main__":
    main()
