"""Deterministic offline tests for Sprint 2 hybrid retrieval and FTS5 search."""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.config import settings  # noqa: E402
from src.db import get_connection, init_db, search_knowledge_fts  # noqa: E402
from src.retrieval import (  # noqa: E402
    cosine_similarity_matrix,
    deserialize_embedding,
    reciprocal_rank_fusion,
    retrieve,
    serialize_embedding,
)


def test_rrf_deterministic_ranking_and_boost() -> None:
    dense = [
        {"id": 10, "doc_title": "Doc A"},
        {"id": 20, "doc_title": "Doc B"},
        {"id": 30, "doc_title": "Doc C"},
    ]
    fts = [
        {"id": 20, "doc_title": "Doc B"},
        {"id": 40, "doc_title": "Doc D"},
        {"id": 10, "doc_title": "Doc A"},
    ]

    fused = reciprocal_rank_fusion([dense, fts], k=60, top_n=4)
    assert [row["id"] for row in fused] == [20, 10, 40, 30]
    assert fused[0]["rrf_score"] == pytest.approx((1 / 62) + (1 / 61))
    assert fused[1]["rrf_score"] == pytest.approx((1 / 61) + (1 / 63))
    assert fused[2]["rrf_score"] == pytest.approx(1 / 62)
    assert fused[3]["rrf_score"] == pytest.approx(1 / 63)


def test_cosine_similarity_and_float32_serialization() -> None:
    vec = np.array([3.0, 4.0, 0.0, 0.0], dtype=np.float32)
    blob = serialize_embedding(vec)
    restored = deserialize_embedding(blob)
    assert restored.dtype == np.float32
    assert np.allclose(restored, vec)

    doc_matrix = np.array(
        [
            [1.0, 0.0, 0.0, 0.0],
            [3.0, 4.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
        ],
        dtype=np.float32,
    )
    sims = cosine_similarity_matrix(vec, doc_matrix)
    assert sims[1] == pytest.approx(1.0)
    assert sims[0] == pytest.approx(0.6)
    assert sims[2] == pytest.approx(0.0)


def test_retrieve_modes_offline_with_mock_vectors(tmp_path: Path) -> None:
    db_path = tmp_path / "mini.db"
    conn = get_connection(db_path, readonly=False)
    try:
        init_db(conn)
        chunks = [
            (
                "Runbook: OOMKilled Triage",
                "runbook",
                "order-service",
                "OOMKilled, EXIT_137",
                "Triage",
                "rb_oom.md",
                "## Triage\nCheck OOMKilled Exit Code 137 on order-service pods.",
                "h1",
                serialize_embedding([0.9, 0.1, 0.0, 0.0]),
            ),
            (
                "Postmortem: Order Cache Leak",
                "postmortem",
                "order-service",
                "OOMKilled, EXIT_137",
                "Root Cause",
                "pm_oom.md",
                "## Root Cause\nUnbounded PDF invoice cache caused OOMKilled.",
                "h2",
                serialize_embedding([0.85, 0.2, 0.0, 0.0]),
            ),
            (
                "Runbook: DB Pool Recovery",
                "runbook",
                "inventory-service",
                "DB_POOL_EXHAUSTED, SQLSTATE_53300",
                "SQLSTATE 53300",
                "rb_db.md",
                "## SQLSTATE 53300\nInspect pg_stat_activity when DB_POOL_EXHAUSTED fires.",
                "h3",
                serialize_embedding([0.1, 0.9, 0.0, 0.0]),
            ),
            (
                "Runbook: Redis Failover",
                "runbook",
                "catalog-service",
                "REDIS_ECONNREFUSED, CACHE_STAMPEDE",
                "Failover",
                "rb_redis.md",
                "## Failover\nRun sentinel failover during REDIS_ECONNREFUSED.",
                "h4",
                serialize_embedding([0.0, 0.1, 0.9, 0.0]),
            ),
        ]
        conn.executemany(
            """
            INSERT INTO knowledge_chunks (
                doc_title, doc_type, service, error_codes,
                section_title, source_path, content, content_hash, embedding
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            chunks,
        )
        conn.commit()

        query_vec = np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)

        dense_hits = retrieve(
            "OOMKilled on order-service",
            mode="dense",
            top_k=2,
            conn=conn,
            embed_fn=lambda _: query_vec,
        )
        assert [h["doc_title"] for h in dense_hits] == [
            "Runbook: OOMKilled Triage",
            "Postmortem: Order Cache Leak",
        ]

        # Query mentions SQLSTATE 53300 while vector points partially toward DB doc.
        db_vec = np.array([0.2, 0.95, 0.0, 0.0], dtype=np.float32)
        hybrid_hits = retrieve(
            "SQLSTATE 53300 DB_POOL_EXHAUSTED",
            mode="hybrid",
            top_k=2,
            conn=conn,
            embed_fn=lambda _: db_vec,
        )
        assert hybrid_hits[0]["doc_title"] == "Runbook: DB Pool Recovery"

        reranked_hits = retrieve(
            "OOMKilled",
            mode="hybrid_rerank",
            top_k=2,
            conn=conn,
            embed_fn=lambda _: query_vec,
            rerank_fn=lambda _q, cands: {int(c["id"]): (0.99 if "Postmortem" in c["doc_title"] else 0.4) for c in cands},
        )
        assert reranked_hits[0]["doc_title"] == "Postmortem: Order Cache Leak"

        with pytest.raises(ValueError, match="Unsupported retrieval mode"):
            retrieve("OOMKilled", mode="invalid_mode", conn=conn)  # type: ignore[arg-type]
    finally:
        conn.close()


@pytest.mark.parametrize(
    ("query", "expected_service", "expected_code"),
    [
        ("SQLSTATE 53300", "inventory-service", "DB_POOL_EXHAUSTED"),
        ("OOMKilled", "order-service", "OOMKilled"),
        ("Exit Code 137", "order-service", "EXIT_137"),
        ("REDIS_ECONNREFUSED", "catalog-service", "REDIS_ECONNREFUSED"),
    ],
)
def test_fts5_exact_error_codes_sqlstate_and_oomkilled(
    query: str,
    expected_service: str,
    expected_code: str,
) -> None:
    conn = get_connection(settings.db_path, readonly=True)
    try:
        hits = search_knowledge_fts(conn, query, limit=5)
        assert len(hits) >= 1
        assert hits[0]["service"] == expected_service
        assert expected_code in hits[0]["error_codes"]
    finally:
        conn.close()


def test_retrieve_fts_fallback_when_embeddings_null(tmp_path: Path) -> None:
    db_path = tmp_path / "no_embed.db"
    conn = get_connection(db_path, readonly=False)
    try:
        init_db(conn)
        conn.execute(
            """
            INSERT INTO knowledge_chunks (
                doc_title, doc_type, service, error_codes,
                section_title, source_path, content, content_hash, embedding
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
            """,
            (
                "Runbook: OOMKilled Triage",
                "runbook",
                "order-service",
                "OOMKilled, EXIT_137",
                "Triage",
                "rb_oom.md",
                "## Triage\nCheck OOMKilled Exit Code 137 on order-service.",
                "hash-1",
            ),
        )
        conn.commit()

        with pytest.raises(RuntimeError, match="No embeddings found"):
            retrieve("OOMKilled", mode="hybrid", conn=conn, allow_fts_fallback=False)

        fallback_hits = retrieve(
            "OOMKilled",
            mode="hybrid_rerank",
            top_k=3,
            conn=conn,
            allow_fts_fallback=True,
            rerank_fn=lambda _q, cands: {int(c["id"]): 0.9 for c in cands},
        )
        assert len(fallback_hits) == 1
        assert fallback_hits[0]["doc_title"] == "Runbook: OOMKilled Triage"
    finally:
        conn.close()
