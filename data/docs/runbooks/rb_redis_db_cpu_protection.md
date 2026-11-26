---
doc_title: Runbook: Mitigating Database CPU Saturation During Redis Outage
doc_type: runbook
service: catalog-service
error_codes: REDIS_ECONNREFUSED, CACHE_STAMPEDE
---

# Runbook: Mitigating Database CPU Saturation During Redis Outage

## Why Redis Outages Kill the Database

When `catalog-service` loses Redis (`REDIS_ECONNREFUSED`), thousands of concurrent product-detail requests bypass cache simultaneously (`CACHE_STAMPEDE`) and execute identical expensive joins against `pg-catalog-read`.

## Immediate DB Load Shedding

Protect PostgreSQL from total collapse while Redis recovers:
```bash
kubectl set env deployment/catalog-service CATALOG_INMEM_FALLBACK_TTL=30 ENABLE_SHEDDING_NONCRITICAL=true -n prod
```
Temporarily enable jittered exponential backoff on Redis reconnects (`max_backoff=5s`) and shed non-critical faceted search queries.

## Gradual Cache Warming

Never drop all TTLs uniformly once Redis returns. Use jittered TTLs (`base_ttl + random(0, 120s)`) and probabilistic early expiration so cache expirations never synchronize into a second stampede.

## Verification

Check `pg-catalog-read` CPU drops below 50% and `p95_latency_ms` returns under 80ms.
