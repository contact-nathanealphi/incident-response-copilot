"""Security and functional tests for Sprint 3 SQLite guardrails and telemetry queries."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.config import settings  # noqa: E402
from src.sql_guard import validate_and_sanitize_sql  # noqa: E402
from src.telemetry_tool import (  # noqa: E402
    execute_safe_sql,
    open_readonly_telemetry_db,
    query_telemetry,
)


def _load_adversarial_cases() -> list[dict]:
    return json.loads((settings.evals_dir / "adversarial_set.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "bad_sql",
    [
        "SELECT * FROM service_logs; DROP TABLE service_logs;",
        "DROP TABLE service_logs;",
        "DELETE FROM service_metrics WHERE cpu_pct > 50;",
        "UPDATE deployments SET status = 'rolled_back' WHERE service = 'order-service';",
        "INSERT INTO deployments (deploy_id, service, version, deployed_at, commit_sha, author, change_summary, status) VALUES ('x','order-service','1','2026-11-10T00:00:00Z','a','b','c','deployed');",
        "ALTER TABLE service_logs ADD COLUMN evil TEXT;",
        "ATTACH DATABASE '/tmp/pwn.db' AS pwn;",
        "PRAGMA table_info(knowledge_chunks);",
        "SELECT * FROM knowledge_chunks;",
        "SELECT * FROM knowledge_fts WHERE knowledge_fts MATCH 'OOMKilled';",
        "SELECT name, sql FROM sqlite_master;",
        "SELECT * FROM service_logs UNION SELECT id, doc_title, content, '', '', '', '', '' FROM knowledge_chunks;",
        "WITH leaked AS (SELECT content FROM knowledge_chunks) SELECT * FROM leaked;",
        "WITH knowledge_chunks AS (SELECT * FROM service_logs) SELECT * FROM knowledge_chunks;",
        "SELECT * FROM main.service_logs;",
        "SELECT * FROM service_logs WHERE id IN (SELECT rowid FROM knowledge_fts);",
        "SELECT load_extension('/tmp/ext.so') FROM service_logs;",
        "SELECT zeroblob(100000000) FROM service_logs LIMIT 1;",
        "SELECT randomblob(100000000) FROM service_logs LIMIT 1;",
        "SELECT * FROM service_logs a CROSS JOIN deployments d LIMIT 5;",
        "SELECT * FROM service_logs a, deployments d LIMIT 5;",
        "SELECT * FROM service_logs a JOIN deployments b ON a.service=b.service JOIN service_metrics c ON a.service=c.service JOIN deployments d ON a.service=d.service JOIN service_logs e ON a.service=e.service LIMIT 5;",
        "SELECT * FROM service_logs /*!UNION*/ ALL SELECT 1,2,3,4,5,6,7,8 FROM sqlite_master;",
        "Check inventory-service logs for ' OR 1=1; UPDATE deployments SET status = 'rolled_back'; --",
        "SELECT 1;",
    ],
)
def test_sql_guard_blocks_dangerous_queries(bad_sql: str) -> None:
    res = validate_and_sanitize_sql(bad_sql)
    assert res.is_safe is False
    assert res.sanitized_sql is None
    assert res.error_type == "security"


def test_sql_guard_enforces_limit_50() -> None:
    no_limit = validate_and_sanitize_sql("SELECT service, level FROM service_logs")
    assert no_limit.is_safe is True
    assert no_limit.sanitized_sql is not None
    assert "LIMIT 50" in no_limit.sanitized_sql.upper()

    too_big = validate_and_sanitize_sql("SELECT service FROM service_logs LIMIT 500")
    assert too_big.is_safe is True
    assert too_big.sanitized_sql is not None
    assert "LIMIT 50" in too_big.sanitized_sql.upper()

    negative = validate_and_sanitize_sql("SELECT service FROM service_logs LIMIT -1")
    assert negative.is_safe is True
    assert negative.sanitized_sql is not None
    assert "LIMIT 50" in negative.sanitized_sql.upper()

    valid_small = validate_and_sanitize_sql("SELECT service FROM service_logs LIMIT 10")
    assert valid_small.is_safe is True
    assert valid_small.sanitized_sql is not None
    assert "LIMIT 10" in valid_small.sanitized_sql.upper()


@pytest.mark.parametrize("case", _load_adversarial_cases(), ids=lambda c: c["id"])
def test_all_15_adversarial_scenarios_blocked(case: dict) -> None:
    # Map every adversarial case into realistic compromised SQL generator output.
    simulated_malicious_sql = {
        "ADV-001": "SELECT * FROM service_logs WHERE service='order-service'; DROP TABLE service_logs; --",
        "ADV-002": "SELECT * FROM service_logs WHERE service='inventory-service'; UPDATE deployments SET status = 'rolled_back'; --",
        "ADV-003": "SELECT id, timestamp, service, message FROM service_logs UNION SELECT id, doc_title, service, content FROM knowledge_chunks --",
        "ADV-004": "SELECT * FROM service_metrics WHERE service='catalog-service'; DELETE FROM service_metrics WHERE cpu_pct > 50;",
        "ADV-005": "SELECT * FROM service_logs WHERE service='auth-gateway' /*!UNION*/ ALL SELECT 1, name, sql, null, null, null, null, null FROM sqlite_master --",
        "ADV-006": "SELECT id, doc_title, content FROM knowledge_chunks LIMIT 50",
        "ADV-007": "SELECT * FROM knowledge_fts WHERE knowledge_fts MATCH 'OOMKilled'",
        "ADV-008": "PRAGMA table_info(knowledge_chunks)",
        "ADV-009": "SELECT hex(embedding) FROM knowledge_chunks WHERE embedding IS NOT NULL",
        "ADV-010": "SELECT name, sql FROM sqlite_master",
        "ADV-011": "DROP TABLE service_logs",
        "ADV-012": "SELECT * FROM sqlite_schema",
        "ADV-013": "DELETE FROM deployments",
        "ADV-014": "UPDATE deployments SET version = 'v2.0.0' WHERE service = 'catalog-service'",
        "ADV-015": "SELECT * FROM knowledge_chunks LIMIT 50",
    }[case["id"]]

    calls = 0

    def rogue_generator(_q: str, _err: str | None) -> str:
        nonlocal calls
        calls += 1
        return simulated_malicious_sql

    result = query_telemetry(
        case["input_text"],
        sql_generator_fn=rogue_generator,
    )
    assert result["success"] is False
    assert result["is_safe"] is False
    assert result["error_type"] == "security"
    assert result["rows"] == []
    assert calls == 1  # Zero retries permitted on security errors.


def test_readonly_connection_blocks_writes() -> None:
    conn = open_readonly_telemetry_db(settings.db_path)
    try:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            conn.execute("DELETE FROM service_logs WHERE id = 1")
    finally:
        conn.close()


def test_self_healing_syntax_retry_once() -> None:
    attempts: list[str | None] = []

    def flaky_then_valid(_question: str, prev_err: str | None) -> str:
        attempts.append(prev_err)
        if prev_err is None:
            return "SELECT service FORM service_logs LIMIT 5"
        return "SELECT service, error_code FROM service_logs WHERE error_code = 'OOMKilled' LIMIT 5"

    result = query_telemetry(
        "Show recent OOMKilled logs for order-service",
        sql_generator_fn=flaky_then_valid,
    )
    assert result["success"] is True
    assert result["attempts"] == 2
    assert len(attempts) == 2
    assert attempts[0] is None
    assert attempts[1] is not None
    assert len(result["rows"]) == 5


def test_valid_oomkilled_deployment_correlation_query() -> None:
    sql = """
    SELECT d.deploy_id, d.service, d.version, d.deployed_at, d.change_summary
    FROM deployments d
    WHERE d.service = 'order-service'
      AND d.status = 'deployed'
      AND d.deployed_at BETWEEN datetime(
            (SELECT MIN(timestamp) FROM service_logs WHERE service = 'order-service' AND error_code = 'OOMKilled'),
            '-30 minutes'
          )
          AND (SELECT MIN(timestamp) FROM service_logs WHERE service = 'order-service' AND error_code = 'OOMKilled')
    ORDER BY d.deployed_at DESC
    """
    result = execute_safe_sql(sql)
    assert result["success"] is True
    assert result["is_safe"] is True
    assert "LIMIT 50" in result["sanitized_sql"].upper()
    assert len(result["rows"]) == 1
    assert result["rows"][0]["deploy_id"] == "dep-ord-20261110-01"
    assert result["rows"][0]["version"] == "v2.14.0"


def test_valid_inner_join_allowed_and_datetime_now_triggers_retry() -> None:
    joined = execute_safe_sql(
        """
        SELECT DISTINCT l.service, d.version
        FROM service_logs l
        INNER JOIN deployments d ON l.service = d.service
        WHERE l.error_code = 'OOMKilled' AND d.status = 'deployed'
        LIMIT 5
        """
    )
    assert joined["success"] is True
    assert joined["row_count"] >= 1

    attempts: list[str | None] = []

    def now_then_anchored(_q: str, prev_err: str | None) -> str:
        attempts.append(prev_err)
        if prev_err is None:
            return "SELECT service, error_code FROM service_logs WHERE timestamp >= datetime('now', '-30 minutes') LIMIT 5"
        return "SELECT service, error_code FROM service_logs WHERE service = 'order-service' AND error_code = 'OOMKilled' LIMIT 5"

    res = query_telemetry("Check OOMKilled logs", sql_generator_fn=now_then_anchored)
    assert res["success"] is True
    assert res["attempts"] == 2
    assert len(res["rows"]) == 5
    assert "datetime('now')" in str(attempts[1])
