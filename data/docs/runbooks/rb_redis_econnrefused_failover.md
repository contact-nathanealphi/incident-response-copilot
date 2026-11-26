---
doc_title: Runbook: REDIS_ECONNREFUSED Failover & Cache Stampede Protection
doc_type: runbook
service: catalog-service
error_codes: REDIS_ECONNREFUSED, CACHE_STAMPEDE
---

# Runbook: REDIS_ECONNREFUSED Failover & Cache Stampede Protection

## Symptoms and Root Context

`catalog-service` emits `REDIS_ECONNREFUSED` (`connect: connection refused` on port 6379) followed immediately by `CACHE_STAMPEDE` warnings and `catalog` origin PostgreSQL CPU surging past 90%. Note: this pattern typically stems from Redis primary restart, memory eviction pause, or Sentinel failover rather than a recent application deployment.

## Redis Cluster & Sentinel Inspection

Verify Redis primary health and Sentinel quorum before changing app configuration:
```bash
redis-cli -h redis-catalog-01 -p 6379 PING
redis-cli -h redis-sentinel-01 -p 26379 SENTINEL get-master-addr-by-name catalog-master
kubectl get pods -n cache -l app=redis-catalog
```

## Failover and Stampede Containment

1. If master is down or evicted, trigger manual Sentinel failover (`SENTINEL failover catalog-master`) or restart the failed Redis pod.
2. Enable request coalescing (`SINGLEFLIGHT_ENABLED=true`) and serve stale-while-revalidate cached responses (`STALE_TTL_SEC=300`) via config flag without rolling back unrelated code.
3. Warm hot top-500 product keys gradually to avoid thundering herd.

## Recovery Confirmation

Confirm `redis_connected_clients` stabilizes, `cache_hit_ratio` recovers above 92%, and `catalog-service` DB CPU falls under 40%.
