---
doc_title: Postmortem: Inventory Service DB_POOL_EXHAUSTED From Unindexed Query
doc_type: postmortem
service: inventory-service
error_codes: DB_POOL_EXHAUSTED, SQLSTATE_53300
---

# Postmortem: Inventory Service DB_POOL_EXHAUSTED From Unindexed Query

## Incident Overview

At 08:58Z on 2026-11-10, `inventory-service` experienced severe latency (4200ms p95) and 45% error rate due to `DB_POOL_EXHAUSTED` (`SQLSTATE 53300`). The incident followed the 08:50Z deployment of `v3.8.2` (`dep-inv-20261110-01`).

## Root Cause

`v3.8.2` launched a warehouse SKU search endpoint issuing `SELECT * FROM sku_catalog WHERE sku LIKE '%term%'`. Without a trigram index, each query took 14–20 seconds, pinning all 100 connections in the `inventory-service` pool and exhausting PostgreSQL `max_connections`.

## Resolution

On-call terminated blocked queries via `pg_terminate_backend`, rolled back `inventory-service` to `v3.8.1`, and restored sub-100ms p95 latency by 09:22Z.

## Preventive Follow-Ups

1. Apply mandatory `statement_timeout = 3000ms` at the PgBouncer/role layer.
2. Require `EXPLAIN (ANALYZE, BUFFERS)` review in CI for any new query touching `sku_catalog`.
3. Add GIN trigram index before re-enabling substring SKU search.
