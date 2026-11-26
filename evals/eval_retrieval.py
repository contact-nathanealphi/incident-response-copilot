"""Retrieval ablation benchmark comparing dense (V0), hybrid (V1), and hybrid_rerank (V2)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
from google import genai

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.cache_and_metrics import MetricsTracker, SQLiteCache  # noqa: E402
from src.config import settings  # noqa: E402
from src.db import get_connection  # noqa: E402
from src.ingestion import populate_embeddings  # noqa: E402
from src.retrieval import RetrievalMode, retrieve  # noqa: E402

ERROR_CODE_ALIASES: dict[str, tuple[str, ...]] = {
    "OOMKilled": ("OOMKilled", "EXIT_137", "Exit Code 137"),
    "DB_POOL_EXHAUSTED": ("DB_POOL_EXHAUSTED", "SQLSTATE 53300", "SQLSTATE_53300"),
    "REDIS_ECONNREFUSED": ("REDIS_ECONNREFUSED", "CACHE_STAMPEDE"),
    "HTTP_502_UPSTREAM_CRASH": ("HTTP_502_UPSTREAM_CRASH", "HTTP_502", "HTTP 502"),
    "PAYMENT_429_RATE_LIMIT": ("PAYMENT_429_RATE_LIMIT", "HTTP_429", "HTTP 429"),
    "JWT_EXPIRED_401": ("JWT_EXPIRED_401", "HTTP_401", "HTTP 401"),
}

MODES: tuple[tuple[str, RetrievalMode], ...] = (
    ("V0_dense", "dense"),
    ("V1_hybrid", "hybrid"),
    ("V2_hybrid_rerank", "hybrid_rerank"),
)


def is_exact_error_code_case(item: dict[str, Any]) -> bool:
    """Return True if the alert text contains a literal error code or SQL/HTTP code."""
    alert = str(item["alert_text"])
    expected_code = str(item["expected_error_code"])
    tokens = ERROR_CODE_ALIASES.get(expected_code, (expected_code,))
    return any(tok in alert for tok in tokens)


def evaluate_mode(
    cases: list[dict[str, Any]],
    mode: RetrievalMode,
    *,
    conn: Any,
    client: Any,
    cache: SQLiteCache,
) -> dict[str, Any]:
    """Evaluate a single retrieval mode across all provided golden cases."""
    recalls: list[float] = []
    mrrs: list[float] = []
    exact_recalls: list[float] = []
    exact_mrrs: list[float] = []
    latencies_ms: list[float] = []
    tracker = MetricsTracker(cfg=settings)

    for item in cases:
        expected_titles = set(item["expected_doc_titles"])
        t0 = time.perf_counter()
        hits = retrieve(
            query=item["alert_text"],
            mode=mode,
            top_k=5,
            conn=conn,
            cfg=settings,
            client=client,
            cache=cache,
            tracker=tracker,
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        retrieved_titles = {h["doc_title"] for h in hits}
        recall = len(retrieved_titles & expected_titles) / len(expected_titles)
        recalls.append(recall)

        rr = 0.0
        for rank, hit in enumerate(hits, start=1):
            if hit["doc_title"] in expected_titles:
                rr = 1.0 / rank
                break
        mrrs.append(rr)

        if is_exact_error_code_case(item):
            exact_recalls.append(recall)
            exact_mrrs.append(rr)

    return {
        "mode": mode,
        "num_cases": len(cases),
        "exact_error_code_cases": len(exact_recalls),
        "recall_at_5": round(float(np.mean(recalls)) if recalls else 0.0, 4),
        "mrr_at_5": round(float(np.mean(mrrs)) if mrrs else 0.0, 4),
        "exact_error_code_recall_at_5": round(
            float(np.mean(exact_recalls)) if exact_recalls else 0.0, 4
        ),
        "exact_error_code_mrr_at_5": round(
            float(np.mean(exact_mrrs)) if exact_mrrs else 0.0, 4
        ),
        "avg_latency_ms": round(float(np.mean(latencies_ms)) if latencies_ms else 0.0, 2),
        "p95_latency_ms": round(
            float(np.percentile(latencies_ms, 95)) if latencies_ms else 0.0, 2
        ),
        "api_cost_usd": round(tracker.total_cost_usd, 6),
    }


def render_markdown_table(results: list[dict[str, Any]]) -> str:
    """Render retrieval ablation metrics as a Markdown comparison table."""
    lines = [
        "| Variant | Mode | Recall@5 | MRR@5 | Exact-Code Recall@5 | Exact-Code MRR@5 | Avg Latency (ms) | p95 Latency (ms) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in results:
        lines.append(
            f"| {row['variant']} | `{row['mode']}` | {row['recall_at_5']:.3f} | "
            f"{row['mrr_at_5']:.3f} | {row['exact_error_code_recall_at_5']:.3f} | "
            f"{row['exact_error_code_mrr_at_5']:.3f} | {row['avg_latency_ms']:.1f} | "
            f"{row['p95_latency_ms']:.1f} |"
        )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run V0/V1/V2 retrieval ablation benchmark.")
    parser.add_argument(
        "--split",
        choices=("tuning", "held_out", "all"),
        default="tuning",
        help="Dataset split from evals/golden_set.json (default: tuning).",
    )
    parser.add_argument("--limit", type=int, default=None, help="Optional max cases to evaluate.")
    parser.add_argument(
        "--output",
        type=Path,
        default=settings.eval_results_dir / "retrieval_ablation.json",
        help="Output JSON path.",
    )
    args = parser.parse_args()

    golden_path = settings.evals_dir / "golden_set.json"
    all_cases = json.loads(golden_path.read_text(encoding="utf-8"))
    cases = all_cases if args.split == "all" else [c for c in all_cases if c["split"] == args.split]
    if args.limit is not None:
        cases = cases[: max(0, args.limit)]

    client = genai.Client(api_key=settings.require_api_key())
    cache = SQLiteCache(settings.cache_db_path)

    conn = get_connection(settings.db_path, readonly=False)
    try:
        emb_stats = populate_embeddings(conn, cfg=settings, client=client, cache=cache)
    finally:
        conn.close()

    ro_conn = get_connection(settings.db_path, readonly=True)
    try:
        ablation_rows: list[dict[str, Any]] = []
        for variant, mode in MODES:
            metrics = evaluate_mode(cases, mode, conn=ro_conn, client=client, cache=cache)
            ablation_rows.append({"variant": variant, **metrics})
    finally:
        ro_conn.close()

    payload = {
        "split": args.split,
        "num_cases": len(cases),
        "embedding_sync": emb_stats,
        "results": ablation_rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"Embedding sync: {emb_stats}")
    print(f"Split: {args.split} ({len(cases)} cases)\n")
    print(render_markdown_table(ablation_rows))
    print(f"\nSaved retrieval ablation report to {args.output}")


if __name__ == "__main__":
    main()
