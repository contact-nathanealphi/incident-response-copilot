---
doc_title: Postmortem: Catalog Service Cache Stampede After Redis Primary Restart
doc_type: postmortem
service: catalog-service
error_codes: REDIS_ECONNREFUSED, CACHE_STAMPEDE
---

# Postmortem: Catalog Service Cache Stampede After Redis Primary Restart

## Incident Summary

From 09:30Z to 09:55Z on 2026-11-10, `catalog-service` suffered `REDIS_ECONNREFUSED` errors and a `CACHE_STAMPEDE` that drove database CPU to 96.5% and p95 latency to 2600ms. No deployment occurred on `catalog-service` (last release `v1.19.0` was 48+ hours earlier on 2026-11-08).

## Root Cause

The primary Redis node (`redis-catalog-01`) underwent an unexpected kernel OOM restart triggered by snapshot RDB fork pressure, temporarily refusing TCP 6379 connections. `catalog-service` lacked singleflight request coalescing and a local L1 fallback cache, forwarding 100% of cache misses directly to PostgreSQL.

## Mitigation

SRE promoted the Redis replica via Sentinel, enabled `CATALOG_INMEM_FALLBACK_TTL=30`, and pre-warmed top product SKUs. Latency normalized at 09:55Z.

## Action Items

1. Add `singleflight` deduplication per cache key in `catalog-service`.
2. Maintain an in-process 15-second L1 circuit-breaker cache for hot catalog items.
3. Disable RDB background snapshots on primary Redis in favor of replica-only persistence.
