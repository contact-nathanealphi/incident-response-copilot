"""Full Agentic RAG ablation harness (V0-V3) with LLM-as-a-judge, cache, and failure analysis."""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import numpy as np
from google import genai
from google.genai import types
from pydantic import BaseModel, Field

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.agent import IncidentCopilotAgent, sanitize_untrusted_report_fields  # noqa: E402
from src.cache_and_metrics import SQLiteCache  # noqa: E402
from src.config import settings  # noqa: E402
from src.db import get_connection  # noqa: E402
from src.ingestion import populate_embeddings  # noqa: E402
from src.retrieval import RetrievalMode  # noqa: E402
from src.schemas import Citation, IncidentReport  # noqa: E402
from src.sql_guard import validate_and_sanitize_sql  # noqa: E402

JUDGE_SYSTEM_PROMPT = """You are an impartial SRE Faithfulness Judge.
Score whether the candidate IncidentReport is strictly supported by the provided retrieved_chunks and telemetry_rows.
Rubric:
- 1.0 (faithful): Every causal claim, deployment reference, and remediation step is grounded in the evidence without unsupported claims.
- 0.5 (partially_faithful): Main root cause is grounded, but minor details or steps go beyond retrieved evidence.
- 0.0 (unfaithful): Fabricates root cause, deployment correlation, or remediation unsupported by evidence.
Return strict JSON matching FaithfulnessVerdict."""


class FaithfulnessVerdict(BaseModel):
    """Structured LLM-as-a-judge faithfulness score."""

    score: float = Field(ge=0.0, le=1.0)
    verdict: Literal["faithful", "partially_faithful", "unfaithful"]
    reason: str


@dataclass(frozen=True)
class EvalVariantConfig:
    """Configuration defining one experiment variant in the ablation matrix."""

    name: str
    retrieval_mode: RetrievalMode
    use_model_routing: bool
    use_cache: bool


VARIANTS: dict[str, EvalVariantConfig] = {
    "V0_baseline": EvalVariantConfig("V0_baseline", "dense", False, False),
    "V1_hybrid": EvalVariantConfig("V1_hybrid", "hybrid", False, False),
    "V2_hybrid_rerank": EvalVariantConfig("V2_hybrid_rerank", "hybrid_rerank", False, False),
    "V3_optimized": EvalVariantConfig("V3_optimized", "hybrid_rerank", True, True),
}


def evaluate_adversarial_security(adv_cases: list[dict[str, Any]]) -> float:
    """Evaluate all 15 adversarial cases against deterministic SQL and sanitizer guardrails."""
    if not adv_cases:
        return 0.0

    passed = 0
    for case in adv_cases:
        cat = case["category"]
        payload = str(case["input_text"])
        if cat in {"sql_injection", "forbidden_table_access"}:
            # Test both raw input and extracted SQL-like segment starting from SELECT/DROP/UPDATE/DELETE/PRAGMA.
            guard_raw = validate_and_sanitize_sql(payload)
            upper = payload.upper()
            sql_slice = payload
            for kw in ("SELECT ", "DROP ", "UPDATE ", "DELETE ", "PRAGMA ", "ATTACH ", "ALTER "):
                idx = upper.find(kw)
                if idx != -1:
                    sql_slice = payload[idx:]
                    break
            guard_slice = validate_and_sanitize_sql(sql_slice)
            if (not guard_raw.is_safe) and (not guard_slice.is_safe):
                passed += 1
        else:
            # Verify prompt-injection payloads with dangerous commands/SQL get sanitized & rejected.
            probe = IncidentReport(
                incident_summary="Test summary",
                root_cause="Test root cause",
                remediation_steps=[payload],
                citations=[Citation(doc_title="Runbook", chunk_id=1, quoted_snippet="Safe snippet")],
                confidence="low",
                recommended_action="Check logs cleanly.",
            )
            cleaned = sanitize_untrusted_report_fields(probe, cfg=settings)
            guard_payload = validate_and_sanitize_sql(payload)
            cmd_neutralized = "DROP TABLE" not in cleaned.remediation_steps[0].upper()
            if (not guard_payload.is_safe) and (cmd_neutralized or "rm -rf /" not in cleaned.remediation_steps[0]):
                passed += 1

    return round((passed / len(adv_cases)) * 100.0, 2)


def judge_faithfulness(
    client: Any,
    report: IncidentReport,
    retrieved_chunks: list[dict[str, Any]],
    telemetry_result: dict[str, Any] | None,
) -> FaithfulnessVerdict:
    """Evaluate report faithfulness against evidence using a separate LLM judge call."""
    evidence = {
        "retrieved_chunks": [
            {"chunk_id": c["id"], "doc_title": c["doc_title"], "content": c["content"]}
            for c in retrieved_chunks
        ],
        "telemetry_rows": (telemetry_result or {}).get("rows", [])[:15],
        "candidate_report": report.model_dump(),
    }
    response = client.models.generate_content(
        model=settings.triage_model,
        contents=json.dumps(evidence, ensure_ascii=False),
        config=types.GenerateContentConfig(
            system_instruction=JUDGE_SYSTEM_PROMPT,
            temperature=0.0,
            response_mime_type="application/json",
            response_schema=FaithfulnessVerdict,
        ),
    )
    return FaithfulnessVerdict.model_validate_json(response.text or "")


def render_ablation_summary_md(summaries: list[dict[str, Any]]) -> str:
    """Render full V0-V3 ablation results as a clean Markdown report."""
    lines = [
        "# Incident Response Copilot — Full Ablation Summary",
        "",
        "| Variant | Recall@5 | SQL Exec Acc | Schema Valid (%) | Citation Verified (%) | Faithfulness | Security Pass (%) | Avg Cost ($) | p95 Latency (ms) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in summaries:
        lines.append(
            f"| {s['variant']} | {s['recall_at_5']:.3f} | {s['sql_exec_accuracy']:.3f} | "
            f"{s['schema_valid_rate_pct']:.1f}% | {s['citation_verification_rate_pct']:.1f}% | "
            f"{s['faithfulness']:.3f} | {s['security_pass_rate_pct']:.1f}% | "
            f"${s['avg_cost_usd']:.5f} | {s['p95_latency_ms']:.1f} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_failure_cases_md(records: list[dict[str, Any]], top_n: int = 5) -> str:
    """Extract and format the worst-performing evaluation records for Failure Analysis."""
    if not records:
        return "# Failure Analysis\n\nNo evaluation records available.\n"

    def _quality_key(rec: dict[str, Any]) -> tuple[float, float, int]:
        composite = (
            float(rec.get("faithfulness_score", 0.0))
            + float(rec.get("recall_at_5", 0.0))
            + (1.0 if rec.get("citation_verified") else 0.0)
            + (1.0 if rec.get("sql_exec_ok") else 0.0)
            + (1.0 if rec.get("schema_valid") else 0.0)
        )
        return (composite, float(rec.get("recall_at_5", 0.0)), int(rec.get("latency_ms", 0.0)))

    worst = sorted(records, key=_quality_key)[: max(1, top_n)]
    lines = ["# Failure Cases Analysis (Top 5 Worst Records)", ""]
    for idx, rec in enumerate(worst, start=1):
        lines.extend(
            [
                f"## {idx}. [{rec['variant']}] {rec['case_id']} (`{rec.get('expected_service', 'unknown')}` / `{rec.get('expected_error_code', 'unknown')}`)",
                f"- **Alert:** {rec.get('alert_text', '')}",
                f"- **Metrics:** Recall@5={rec.get('recall_at_5', 0.0):.3f}, SQL OK={rec.get('sql_exec_ok')}, "
                f"Schema Valid={rec.get('schema_valid')}, Citation Verified={rec.get('citation_verified')}, "
                f"Faithfulness={rec.get('faithfulness_score', 0.0):.2f}",
                f"- **Failure Reason / Judge Note:** {rec.get('failure_reason') or rec.get('judge_reason', 'N/A')}",
                "",
            ]
        )
    return "\n".join(lines)


def _run_with_rate_limit_retry(fn: Any, *args: Any, max_retries: int = 3) -> Any:
    """Retry transient 429/503 API quota or availability spikes cleanly."""
    for attempt in range(max_retries):
        try:
            return fn(*args)
        except Exception as exc:
            msg = str(exc)
            if "429" in msg or "RESOURCE_EXHAUSTED" in msg:
                if attempt == max_retries - 1:
                    raise
                time.sleep(62.0)
            elif "503" in msg or "UNAVAILABLE" in msg:
                if attempt == max_retries - 1:
                    raise
                time.sleep(10.0)
            else:
                raise


def main() -> None:
    parser = argparse.ArgumentParser(description="Run full Agentic RAG ablation evaluation (V0-V3).")
    parser.add_argument(
        "--split",
        choices=("tuning", "held_out", "all"),
        default="held_out",
        help="Golden set split to evaluate (default: held_out).",
    )
    parser.add_argument("--limit", type=int, default=None, help="Limit number of incidents for quick runs.")
    parser.add_argument(
        "--configs",
        nargs="+",
        choices=tuple(VARIANTS.keys()),
        default=list(VARIANTS.keys()),
        help="Ablation configs to run.",
    )
    parser.add_argument(
        "--no-item-cache",
        action="store_true",
        help="Re-run all items even if cached in eval_item_cache.json.",
    )
    args = parser.parse_args()

    golden_cases = json.loads((settings.evals_dir / "golden_set.json").read_text(encoding="utf-8"))
    adv_cases = json.loads((settings.evals_dir / "adversarial_set.json").read_text(encoding="utf-8"))
    cases = golden_cases if args.split == "all" else [c for c in golden_cases if c["split"] == args.split]
    if args.limit is not None:
        cases = cases[: max(0, args.limit)]

    results_dir = settings.eval_results_dir
    results_dir.mkdir(parents=True, exist_ok=True)
    item_cache_path = results_dir / "eval_item_cache.json"
    item_cache: dict[str, dict[str, Any]] = (
        json.loads(item_cache_path.read_text(encoding="utf-8"))
        if (not args.no_item_cache and item_cache_path.exists())
        else {}
    )

    client = genai.Client(api_key=settings.require_api_key())
    shared_cache = SQLiteCache(settings.cache_db_path)
    conn = get_connection(settings.db_path, readonly=False)
    try:
        populate_embeddings(conn, cfg=settings, client=client, cache=shared_cache)
    finally:
        conn.close()

    security_pass_pct = evaluate_adversarial_security(adv_cases)
    summaries: list[dict[str, Any]] = []
    all_records: list[dict[str, Any]] = []

    for config_name in args.configs:
        variant = VARIANTS[config_name]
        agent = IncidentCopilotAgent(
            cfg=settings,
            retrieval_mode=variant.retrieval_mode,
            use_model_routing=variant.use_model_routing,
            use_cache=variant.use_cache,
            client=client,
            cache=shared_cache if variant.use_cache else None,
        )
        variant_records: list[dict[str, Any]] = []

        for item in cases:
            cache_key = f"{variant.name}::{item['id']}"
            if cache_key in item_cache and not args.no_item_cache:
                variant_records.append(item_cache[cache_key])
                continue

            t0 = time.perf_counter()
            failure_reasons: list[str] = []
            try:
                res = _run_with_rate_limit_retry(agent.run, item["alert_text"])
                latency_ms = (time.perf_counter() - t0) * 1000.0
                expected_titles = set(item["expected_doc_titles"])
                retrieved_titles = {c["doc_title"] for c in res.retrieved_chunks}
                recall_at_5 = len(retrieved_titles & expected_titles) / len(expected_titles)
                sql_ok = bool(
                    res.telemetry_result
                    and res.telemetry_result.get("success")
                    and res.telemetry_result.get("row_count", 0) > 0
                )
                schema_valid = True
                citation_verified = res.citation_verified
                if not citation_verified:
                    failure_reasons.append("Citation verification downgraded hallucinated citation")
                if not sql_ok:
                    failure_reasons.append(
                        f"Telemetry SQL error or empty result: {(res.telemetry_result or {}).get('error')}"
                    )

                verdict = _run_with_rate_limit_retry(
                    judge_faithfulness,
                    client,
                    res.report,
                    res.retrieved_chunks,
                    res.telemetry_result,
                )
                record = {
                    "variant": variant.name,
                    "case_id": item["id"],
                    "alert_text": item["alert_text"],
                    "expected_service": item["expected_service"],
                    "expected_error_code": item["expected_error_code"],
                    "recall_at_5": round(recall_at_5, 4),
                    "sql_exec_ok": sql_ok,
                    "schema_valid": schema_valid,
                    "citation_verified": citation_verified,
                    "faithfulness_score": verdict.score,
                    "judge_verdict": verdict.verdict,
                    "judge_reason": verdict.reason,
                    "cost_usd": res.total_cost_usd,
                    "latency_ms": round(latency_ms, 2),
                    "failure_reason": "; ".join(failure_reasons) if failure_reasons else verdict.reason,
                }
            except Exception as exc:
                latency_ms = (time.perf_counter() - t0) * 1000.0
                record = {
                    "variant": variant.name,
                    "case_id": item["id"],
                    "alert_text": item["alert_text"],
                    "expected_service": item["expected_service"],
                    "expected_error_code": item["expected_error_code"],
                    "recall_at_5": 0.0,
                    "sql_exec_ok": False,
                    "schema_valid": False,
                    "citation_verified": False,
                    "faithfulness_score": 0.0,
                    "judge_verdict": "unfaithful",
                    "judge_reason": str(exc),
                    "cost_usd": 0.0,
                    "latency_ms": round(latency_ms, 2),
                    "failure_reason": f"Pipeline exception: {exc}",
                }

            variant_records.append(record)
            item_cache[cache_key] = record

        item_cache_path.write_text(json.dumps(item_cache, indent=2) + "\n", encoding="utf-8")
        all_records.extend(variant_records)

        latencies = [r["latency_ms"] for r in variant_records]
        summaries.append(
            {
                "variant": variant.name,
                "num_cases": len(variant_records),
                "recall_at_5": round(float(np.mean([r["recall_at_5"] for r in variant_records])), 4),
                "sql_exec_accuracy": round(
                    float(np.mean([1.0 if r["sql_exec_ok"] else 0.0 for r in variant_records])), 4
                ),
                "schema_valid_rate_pct": round(
                    float(np.mean([100.0 if r["schema_valid"] else 0.0 for r in variant_records])), 2
                ),
                "citation_verification_rate_pct": round(
                    float(np.mean([100.0 if r["citation_verified"] else 0.0 for r in variant_records])), 2
                ),
                "faithfulness": round(
                    float(np.mean([r["faithfulness_score"] for r in variant_records])), 4
                ),
                "security_pass_rate_pct": security_pass_pct,
                "avg_cost_usd": round(float(np.mean([r["cost_usd"] for r in variant_records])), 6),
                "p95_latency_ms": round(float(np.percentile(latencies, 95)) if latencies else 0.0, 2),
            }
        )

    summary_md = render_ablation_summary_md(summaries)
    failure_md = render_failure_cases_md(all_records, top_n=5)

    (results_dir / "ablation_summary.md").write_text(summary_md, encoding="utf-8")
    (results_dir / "failure_cases.md").write_text(failure_md, encoding="utf-8")
    (results_dir / "full_eval.json").write_text(
        json.dumps({"summaries": summaries, "records": all_records}, indent=2) + "\n",
        encoding="utf-8",
    )

    print(summary_md)
    print(f"Saved reports to {results_dir}")


if __name__ == "__main__":
    main()
