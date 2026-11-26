"""Offline tests for Sprint 5 cache, cost tracking, context caching fallback, and reports."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from evals.run_full_eval import (  # noqa: E402
    evaluate_adversarial_security,
    render_ablation_summary_md,
    render_failure_cases_md,
)
from src.cache_and_metrics import (  # noqa: E402
    ContextCacheManager,
    MetricsTracker,
    SQLiteCache,
)
from src.config import Settings, settings  # noqa: E402


def test_sqlite_cache_embedding_and_response_roundtrip(tmp_path: Path) -> None:
    cache = SQLiteCache(db_path=tmp_path / "cache.db")
    conn = cache._connect()
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(mode).lower() == "wal"
    finally:
        conn.close()

    assert cache.get_embedding("gemini-embedding-001", "RETRIEVAL_DOCUMENT", "abc") is None
    cache.set_embedding("gemini-embedding-001", "RETRIEVAL_DOCUMENT", "abc", b"\x01\x02\x03\x04")
    assert cache.get_embedding("gemini-embedding-001", "RETRIEVAL_DOCUMENT", "abc") == b"\x01\x02\x03\x04"

    assert cache.get_response("triage", "gemini-2.5-flash", "k1") is None
    cache.set_response("triage", "gemini-2.5-flash", "k1", '{"ok":true}', 120, 30)
    cached = cache.get_response("triage", "gemini-2.5-flash", "k1")
    assert cached is not None
    assert cached["response_text"] == '{"ok":true}'
    assert cached["input_tokens"] == 120
    assert cached["output_tokens"] == 30


def test_cost_estimation_and_metrics_tracker_no_langfuse(tmp_path: Path) -> None:
    cfg = Settings(
        project_root=tmp_path,
        data_dir=tmp_path / "data",
        docs_dir=tmp_path / "data" / "docs",
        db_path=tmp_path / "data" / "incident.db",
        evals_dir=tmp_path / "evals",
        gemini_api_key="",
        triage_model="gemini-2.5-flash",
        synthesis_model="gemini-2.5-pro",
        embedding_model="gemini-embedding-001",
    )
    tracker = MetricsTracker(cfg=cfg)
    m1 = tracker.record_call(
        step="triage",
        model="gemini-2.5-flash",
        input_tokens=1_000_000,
        output_tokens=1_000_000,
        latency_ms=120.0,
        cache_hit=False,
    )
    m2 = tracker.record_call(
        step="synth",
        model="gemini-2.5-pro",
        input_tokens=1_000_000,
        output_tokens=0,
        latency_ms=5.0,
        cache_hit=True,
    )
    assert m1.estimated_cost_usd == 0.75
    assert m2.estimated_cost_usd == 0.0
    assert tracker.total_cost_usd == 0.75
    assert tracker.cache_hits == 1
    assert tracker.total_input_tokens == 2_000_000

    # Synthesis models whose name contains "flash" must still use synthesis pricing.
    cfg_flash_both = Settings(
        project_root=tmp_path,
        data_dir=tmp_path / "data",
        docs_dir=tmp_path / "data" / "docs",
        db_path=tmp_path / "data" / "incident.db",
        evals_dir=tmp_path / "evals",
        gemini_api_key="",
        triage_model="gemini-3.1-flash-lite",
        synthesis_model="gemini-3.6-flash",
        embedding_model="gemini-embedding-001",
    )
    assert cfg_flash_both.estimate_cost_usd("gemini-3.6-flash", 1_000_000, 1_000_000) == 11.25


def test_context_cache_manager_safe_fallback_below_threshold() -> None:
    manager = ContextCacheManager()
    # Small corpus safely returns None without calling client.caches.create
    result = manager.get_or_create_corpus_cache(
        client=object(),
        model="gemini-2.5-pro",
        system_instruction="Short system prompt",
        corpus_text="Tiny snippet",
        min_estimated_tokens=4096,
    )
    assert result is None


def test_full_eval_security_and_markdown_renderers() -> None:
    adv_cases = json.loads((settings.evals_dir / "adversarial_set.json").read_text(encoding="utf-8"))
    sec_pass = evaluate_adversarial_security(adv_cases)
    assert sec_pass == 100.0

    summary_md = render_ablation_summary_md(
        [
            {
                "variant": "V3_optimized",
                "recall_at_5": 0.95,
                "sql_exec_accuracy": 0.9,
                "schema_valid_rate_pct": 100.0,
                "citation_verification_rate_pct": 100.0,
                "faithfulness": 0.94,
                "security_pass_rate_pct": 100.0,
                "avg_cost_usd": 0.0021,
                "p95_latency_ms": 1450.0,
            }
        ]
    )
    assert "V3_optimized" in summary_md
    assert "Recall@5" in summary_md

    failure_md = render_failure_cases_md(
        [
            {
                "variant": "V0_baseline",
                "case_id": "GS-010",
                "expected_service": "inventory-service",
                "expected_error_code": "DB_POOL_EXHAUSTED",
                "alert_text": "SQLSTATE 53300 alert",
                "recall_at_5": 0.33,
                "sql_exec_ok": False,
                "schema_valid": True,
                "citation_verified": True,
                "faithfulness_score": 0.5,
                "latency_ms": 900.0,
                "failure_reason": "Dense missed exact SQLSTATE 53300 chunk",
            }
        ],
        top_n=5,
    )
    assert "GS-010" in failure_md
    assert "Dense missed exact SQLSTATE 53300 chunk" in failure_md
