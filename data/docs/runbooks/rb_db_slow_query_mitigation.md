---
doc_title: Runbook: Identifying and Terminating Slow Queries in PostgreSQL
doc_type: runbook
service: inventory-service
error_codes: DB_POOL_EXHAUSTED, SQLSTATE_53300
---

# Runbook: Identifying and Terminating Slow Queries in PostgreSQL

## Detecting Unindexed Full Table Scans

Leading-wildcard predicates such as `WHERE sku LIKE '%ABC%'` bypass standard B-tree indexes and force sequential scans across millions of `sku_catalog` rows, holding DB connections open and causing `DB_POOL_EXHAUSTED`.

## Safe Query Termination

First attempt graceful cancellation before hard termination:
```sql
SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE state = 'active' AND now() - query_start > interval '15 seconds' AND query LIKE '%sku_catalog%';
-- Escalate only if queries remain stuck in lock wait:
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE state = 'active' AND now() - query_start > interval '30 seconds';
```

## Long-Term Indexing and Statement Timeouts

Enforce `SET statement_timeout = '3000ms'` on the `inventory-service` database role so slow queries fail fast instead of starving connection pools. For substring SKU lookups, create a concurrent `pg_trgm` GIN index (`CREATE INDEX CONCURRENTLY idx_sku_trgm ON sku_catalog USING gin (sku gin_trgm_ops)`).

## Post-Termination Checks

Verify replica lag remains under 100ms and CPU utilization on `pg-inventory-01` drops below 45%.
