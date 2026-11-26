---
doc_title: Runbook: DB_POOL_EXHAUSTED (SQLSTATE 53300) Connection Pool Recovery
doc_type: runbook
service: inventory-service
error_codes: DB_POOL_EXHAUSTED, SQLSTATE_53300
---

# Runbook: DB_POOL_EXHAUSTED (SQLSTATE 53300) Connection Pool Recovery

## Symptoms and Error Signatures

`inventory-service` logs `DB_POOL_EXHAUSTED` alongside PostgreSQL `SQLSTATE 53300` (`too_many_connections`) and pool acquisition timeouts after 5000ms. `p95_latency_ms` jumps past 2500ms and error rates reach 25–45% while `pg_stat_activity` shows active connections pinned by long-running queries.

## Diagnostic Commands

Check active pool waiters and PostgreSQL connection saturation immediately:
```sql
SELECT state, wait_event_type, count(*) FROM pg_stat_activity GROUP BY 1, 2;
SELECT pid, now() - query_start AS duration, state, left(query, 120) FROM pg_stat_activity WHERE state != 'idle' ORDER BY duration DESC LIMIT 10;
```

## Recovery and Rollback Steps

1. Check recent `inventory-service` deployments for new search endpoints or ORM migrations.
2. Roll back the offending release if correlated within 30 minutes (`kubectl rollout undo deployment/inventory-service -n prod`).
3. Terminate runaway queries holding pool slots for > 10s using `pg_terminate_backend(pid)`.
4. Verify PgBouncer `default_pool_size` and application `max_overflow` are within PostgreSQL `max_connections`.

## Verification

Confirm `waiting` threads on the connection pool drop to 0, `p95_latency_ms` falls below 150ms, and no `SQLSTATE_53300` errors appear for 5 minutes.
