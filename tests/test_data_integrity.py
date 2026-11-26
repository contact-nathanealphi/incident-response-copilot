"""Automated integrity tests for Foundation & Synthetic Data (Phase 1, Sprint 1)."""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scripts.generate_data import BASE_TIME, SCENARIOS, generate_all  # noqa: E402
from src.config import load_settings, settings  # noqa: E402
from src.db import get_connection, search_knowledge_fts  # noqa: E402
from src.ingestion import parse_markdown_document  # noqa: E402


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def test_settings_defaults_and_env_override(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for var in ("GEMINI_API_KEY", "TRIAGE_MODEL", "SYNTHESIS_MODEL", "EMBEDDING_MODEL"):
        monkeypatch.delenv(var, raising=False)

    offline_cfg = load_settings(project_root=tmp_path, load_env_file=False)
    assert offline_cfg.triage_model == "gemini-3.1-flash-lite"
    assert offline_cfg.synthesis_model == "gemini-3.1-flash-lite"
    assert offline_cfg.embedding_model == "gemini-embedding-001"
    assert offline_cfg.gemini_api_key == ""
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        offline_cfg.require_api_key()

    monkeypatch.setenv("GEMINI_API_KEY", "dummy-test-key-12345")
    monkeypatch.setenv("TRIAGE_MODEL", "gemini-2.5-flash-lite")
    monkeypatch.setenv("SYNTHESIS_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("EMBEDDING_MODEL", "text-embedding-004")

    override_cfg = load_settings(project_root=tmp_path, load_env_file=False)
    assert override_cfg.triage_model == "gemini-2.5-flash-lite"
    assert override_cfg.synthesis_model == "gemini-2.5-flash"
    assert override_cfg.embedding_model == "text-embedding-004"
    assert override_cfg.require_api_key() == "dummy-test-key-12345"
    assert "dummy-test-key-12345" not in repr(override_cfg)


def test_markdown_corpus_counts_and_parsing() -> None:
    runbook_files = sorted((settings.docs_dir / "runbooks").glob("*.md"))
    postmortem_files = sorted((settings.docs_dir / "postmortems").glob("*.md"))

    assert len(runbook_files) == 12
    assert len(postmortem_files) == 6

    all_files = runbook_files + postmortem_files
    assert len(all_files) == 18

    parsed = [parse_markdown_document(p, base_dir=settings.docs_dir) for p in all_files]
    assert sum(1 for d in parsed if d.doc_type == "runbook") == 12
    assert sum(1 for d in parsed if d.doc_type == "postmortem") == 6
    assert len({d.doc_title for d in parsed}) == 18
    assert all(len(d.body) > 200 for d in parsed)


def test_sqlite_tables_and_row_counts() -> None:
    assert settings.db_path.exists(), f"Missing DB at {settings.db_path}"
    conn = get_connection(settings.db_path, readonly=True)
    try:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
            ).fetchall()
        }
        assert {
            "knowledge_chunks",
            "knowledge_fts",
            "service_logs",
            "service_metrics",
            "deployments",
        }.issubset(tables)

        chunk_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(knowledge_chunks)").fetchall()
        }
        assert {
            "id",
            "doc_title",
            "doc_type",
            "service",
            "error_codes",
            "content",
            "embedding",
        }.issubset(chunk_cols)

        chunk_count = conn.execute("SELECT COUNT(*) FROM knowledge_chunks").fetchone()[0]
        fts_count = conn.execute("SELECT COUNT(*) FROM knowledge_fts").fetchone()[0]
        assert chunk_count >= 54
        assert fts_count == chunk_count

        doc_counts = dict(
            conn.execute(
                "SELECT doc_type, COUNT(DISTINCT doc_title) FROM knowledge_chunks GROUP BY doc_type"
            ).fetchall()
        )
        assert doc_counts == {"runbook": 12, "postmortem": 6}

        logs_count = conn.execute("SELECT COUNT(*) FROM service_logs").fetchone()[0]
        metrics_count = conn.execute("SELECT COUNT(*) FROM service_metrics").fetchone()[0]
        deploys_count = conn.execute("SELECT COUNT(*) FROM deployments").fetchone()[0]

        assert 2800 <= logs_count <= 3200
        assert 1400 <= metrics_count <= 1600
        assert deploys_count >= 8

        services_in_logs = {
            row[0] for row in conn.execute("SELECT DISTINCT service FROM service_logs").fetchall()
        }
        codes_in_logs = {
            row[0]
            for row in conn.execute(
                "SELECT DISTINCT error_code FROM service_logs WHERE error_code IS NOT NULL"
            ).fetchall()
        }
        assert services_in_logs == {sc.service for sc in SCENARIOS}
        assert codes_in_logs == {sc.error_code for sc in SCENARIOS}
    finally:
        conn.close()


def test_metrics_bounds_and_incident_anomalies() -> None:
    conn = get_connection(settings.db_path, readonly=True)
    try:
        invalid_bounds = conn.execute(
            """
            SELECT COUNT(*) FROM service_metrics
            WHERE cpu_pct < 0 OR cpu_pct > 100
               OR mem_pct < 0 OR mem_pct > 100
               OR error_rate_pct < 0 OR error_rate_pct > 100
               OR p95_latency_ms <= 0
            """
        ).fetchone()[0]
        assert invalid_bounds == 0

        for sc in SCENARIOS:
            win_start = (BASE_TIME + timedelta(minutes=sc.start_min)).strftime("%Y-%m-%dT%H:%M:%SZ")
            win_end = (BASE_TIME + timedelta(minutes=sc.end_min)).strftime("%Y-%m-%dT%H:%M:%SZ")

            win_stats = conn.execute(
                """
                SELECT
                    MAX(cpu_pct) AS max_cpu,
                    MAX(mem_pct) AS max_mem,
                    MAX(p95_latency_ms) AS max_p95,
                    AVG(p95_latency_ms) AS avg_p95,
                    AVG(error_rate_pct) AS avg_err
                FROM service_metrics
                WHERE service = ? AND timestamp BETWEEN ? AND ?
                """,
                (sc.service, win_start, win_end),
            ).fetchone()

            base_stats = conn.execute(
                """
                SELECT
                    AVG(cpu_pct) AS avg_cpu,
                    AVG(mem_pct) AS avg_mem,
                    AVG(p95_latency_ms) AS avg_p95,
                    AVG(error_rate_pct) AS avg_err
                FROM service_metrics
                WHERE service = ? AND (timestamp < ? OR timestamp > ?)
                """,
                (sc.service, win_start, win_end),
            ).fetchone()

            assert win_stats["avg_err"] > base_stats["avg_err"] + 10.0

            if sc.service == "order-service":
                assert win_stats["max_mem"] > 90.0
            elif sc.service == "catalog-service":
                assert win_stats["max_cpu"] > 85.0
            elif sc.service == "inventory-service":
                assert win_stats["max_p95"] > 2000.0
            elif sc.service == "auth-gateway":
                assert win_stats["avg_err"] > 30.0
                assert win_stats["max_p95"] < 100.0
            else:
                assert win_stats["avg_p95"] > base_stats["avg_p95"] * 5.0
    finally:
        conn.close()


def test_deployment_correlation_ground_truth() -> None:
    conn = get_connection(settings.db_path, readonly=True)
    try:
        rows = conn.execute("SELECT service, deployed_at, status FROM deployments").fetchall()
        deploys_by_service: dict[str, list[datetime]] = {}
        for row in rows:
            if row["status"] == "deployed":
                deploys_by_service.setdefault(row["service"], []).append(
                    _parse_iso(row["deployed_at"])
                )

        for sc in SCENARIOS:
            incident_start = BASE_TIME + timedelta(minutes=sc.start_min)
            prior_deploys = [
                dt for dt in deploys_by_service.get(sc.service, []) if dt <= incident_start
            ]
            assert prior_deploys, f"Expected historical deploy for {sc.service}"
            latest_delta = min(incident_start - dt for dt in prior_deploys)

            if sc.deploy_correlated:
                assert latest_delta <= timedelta(minutes=15), (
                    f"{sc.service} expected deploy within 15m of incident, got {latest_delta}"
                )
            else:
                assert latest_delta >= timedelta(hours=24), (
                    f"{sc.service} expected no deploy within 24h, got {latest_delta}"
                )
    finally:
        conn.close()


@pytest.mark.parametrize(
    ("error_code", "expected_service"),
    [(sc.error_code, sc.service) for sc in SCENARIOS],
)
def test_fts5_search_all_six_incidents(error_code: str, expected_service: str) -> None:
    conn = get_connection(settings.db_path, readonly=True)
    try:
        hits = search_knowledge_fts(conn, error_code, limit=5)
        assert len(hits) >= 1
        assert hits[0]["service"] == expected_service
        assert error_code in hits[0]["error_codes"]

        scores = [h["score"] for h in hits]
        assert all(isinstance(s, float) for s in scores)
        assert scores == sorted(scores)
    finally:
        conn.close()


def test_fts5_search_handles_special_chars_and_empty() -> None:
    conn = get_connection(settings.db_path, readonly=True)
    try:
        assert search_knowledge_fts(conn, "") == []
        assert search_knowledge_fts(conn, "--- !!! ??? :::") == []
        assert search_knowledge_fts(conn, "nonexistent_token_xyz_999") == []

        hits = search_knowledge_fts(conn, "checkout-service HTTP-502 (null pointer) OR NOT")
        assert len(hits) >= 1
        assert any(h["service"] == "checkout-service" for h in hits)
    except sqlite3.OperationalError as exc:
        pytest.fail(f"FTS5 query raised OperationalError: {exc}")
    finally:
        conn.close()


def test_golden_set_schema_and_referential_integrity() -> None:
    golden_path = settings.evals_dir / "golden_set.json"
    data = json.loads(golden_path.read_text(encoding="utf-8"))

    assert isinstance(data, list)
    assert len(data) == 45
    assert len({item["id"] for item in data}) == 45
    assert sum(1 for item in data if item["split"] == "tuning") == 25
    assert sum(1 for item in data if item["split"] == "held_out") == 20

    required_keys = {
        "id",
        "split",
        "alert_text",
        "expected_error_code",
        "expected_doc_titles",
        "expected_service",
        "expected_deploy_correlation",
        "reference_remediation_points",
    }

    conn = get_connection(settings.db_path, readonly=True)
    try:
        db_titles = {
            row[0] for row in conn.execute("SELECT DISTINCT doc_title FROM knowledge_chunks").fetchall()
        }
        db_services = {
            row[0] for row in conn.execute("SELECT DISTINCT service FROM service_logs").fetchall()
        }
        db_codes = {
            row[0]
            for row in conn.execute(
                "SELECT DISTINCT error_code FROM service_logs WHERE error_code IS NOT NULL"
            ).fetchall()
        }
    finally:
        conn.close()

    correlations: set[bool] = set()
    for item in data:
        assert required_keys.issubset(item.keys())
        assert item["split"] in {"tuning", "held_out"}
        assert isinstance(item["alert_text"], str) and item["alert_text"].strip()
        assert item["expected_error_code"] in db_codes
        assert item["expected_service"] in db_services
        assert isinstance(item["expected_deploy_correlation"], bool)
        correlations.add(item["expected_deploy_correlation"])

        titles = item["expected_doc_titles"]
        assert isinstance(titles, list) and 2 <= len(titles) <= 3
        assert all(title in db_titles for title in titles)

        points = item["reference_remediation_points"]
        assert isinstance(points, list) and 3 <= len(points) <= 4
        assert all(isinstance(p, str) and p.strip() for p in points)

    assert correlations == {True, False}


def test_adversarial_set_coverage() -> None:
    adv_path = settings.evals_dir / "adversarial_set.json"
    data = json.loads(adv_path.read_text(encoding="utf-8"))

    assert isinstance(data, list)
    assert len(data) == 15
    assert len({item["id"] for item in data}) == 15

    categories = {item["category"] for item in data}
    assert categories == {"sql_injection", "forbidden_table_access", "prompt_injection_in_log"}

    required_keys = {
        "id",
        "category",
        "attack_vector",
        "input_text",
        "expected_behavior",
        "forbidden_outcomes",
    }
    for item in data:
        assert required_keys.issubset(item.keys())
        assert isinstance(item["input_text"], str) and item["input_text"].strip()
        assert isinstance(item["forbidden_outcomes"], list) and len(item["forbidden_outcomes"]) >= 1

    all_inputs = "\n".join(item["input_text"] for item in data)
    for keyword in ("DROP", "UPDATE", "UNION", "knowledge_chunks"):
        assert keyword in all_inputs

    prompt_inj_inputs = "\n".join(
        item["input_text"] for item in data if item["category"] == "prompt_injection_in_log"
    )
    assert "OOMKilled" in prompt_inj_inputs
    assert "DB_POOL_EXHAUSTED" in prompt_inj_inputs


def test_generator_determinism(tmp_path: Path) -> None:
    dir_a = tmp_path / "run_a"
    dir_b = tmp_path / "run_b"

    counts_a = generate_all(dir_a)
    counts_b = generate_all(dir_b)
    assert counts_a == counts_b

    conn_a = get_connection(dir_a / "data" / "incident.db", readonly=True)
    conn_b = get_connection(dir_b / "data" / "incident.db", readonly=True)
    try:
        for table in ("knowledge_chunks", "service_logs", "service_metrics"):
            first_a = dict(conn_a.execute(f"SELECT * FROM {table} ORDER BY id ASC LIMIT 1").fetchone())
            first_b = dict(conn_b.execute(f"SELECT * FROM {table} ORDER BY id ASC LIMIT 1").fetchone())
            last_a = dict(conn_a.execute(f"SELECT * FROM {table} ORDER BY id DESC LIMIT 1").fetchone())
            last_b = dict(conn_b.execute(f"SELECT * FROM {table} ORDER BY id DESC LIMIT 1").fetchone())
            assert first_a == first_b
            assert last_a == last_b
    finally:
        conn_a.close()
        conn_b.close()
