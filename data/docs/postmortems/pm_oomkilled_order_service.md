---
doc_title: Postmortem: Order Service OOMKilled After v2.14.0 Invoice Cache Deploy
doc_type: postmortem
service: order-service
error_codes: OOMKilled, EXIT_137
---

# Postmortem: Order Service OOMKilled After v2.14.0 Invoice Cache Deploy

## Incident Summary

On 2026-11-10 at 08:22Z, `order-service` began experiencing repeated `OOMKilled` (`Exit Code 137`) pod restarts seven minutes after deploying release `v2.14.0` (`dep-ord-20261110-01`) at 08:15Z. Error rates peaked at 32% and p95 latency degraded to 1850ms for 25 minutes until rollback.

## Root Cause Analysis

Release `v2.14.0` introduced an in-memory PDF invoice cache (`dict[str, bytes]`) keyed by `order_id` with no LRU eviction cap or TTL. Each invoice consumed ~140KB, exhausting the 2048Mi cgroup limit every ~6 minutes under normal checkout volume.

## Timeline and Remediation

08:15Z `v2.14.0` deployed -> 08:22Z memory breached 90% and first pod received `EXIT_137` -> 08:38Z on-call correlated `dep-ord-20261110-01` and ran `kubectl rollout undo` -> 08:47Z service stabilized at 52% memory.

## Action Items and Preventive Controls

1. Replace unbounded dict cache with bounded `LRUCache(maxsize=256)` plus S3 backing.
2. Add automated load-test memory ceiling gate (`< 70%` limit) in CI before `order-service` deploys.
3. Alert when memory slope exceeds +5% per minute for 3 minutes prior to OOM kill.
