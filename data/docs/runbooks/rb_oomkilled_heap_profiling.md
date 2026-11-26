---
doc_title: Runbook: Order Service Memory Leak Profiling & Heap Limits
doc_type: runbook
service: order-service
error_codes: OOMKilled, EXIT_137
---

# Runbook: Order Service Memory Leak Profiling & Heap Limits

## Heap Dump and Allocation Inspection

When `order-service` sustains elevated memory without immediate container crash, capture a live heap profile from a canary pod before restarting it:
```bash
kubectl exec -n prod deploy/order-service -- python -m memray dump --output /tmp/heap.bin
kubectl top pods -n prod -l app=order-service --sort-by=memory
```

## Common Leak Sources in Order Service

Historical leaks stem from unbounded in-memory PDF invoice caches (`pdf_invoice_cache`), unclosed streaming HTTP buffers, or missing LRU eviction caps (`maxsize`). Inspect recent PRs touching document rendering or in-process dictionaries that lack TTL or max-entry bounds.

## Mitigating Cache Size and Cgroup Limits

Ensure container `resources.limits.memory` provides at least 25% headroom above steady-state heap and enforce bounded `functools.lru_cache(maxsize=512)` or external object storage rather than process RAM. Verify `GOMEMLIMIT` or Python `MALLOC_ARENA_MAX=2` is set to avoid native allocator fragmentation.

## Post-Fix Soak Check

Monitor `container_memory_rss` across 30 minutes of peak traffic on canary pods; slope must remain flat (< 1 MiB/min growth) before promoting out of canary.
