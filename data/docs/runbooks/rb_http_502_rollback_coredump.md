---
doc_title: Runbook: Checkout Service Canary Rollback & Core Dump Capture
doc_type: runbook
service: checkout-service
error_codes: HTTP_502_UPSTREAM_CRASH, HTTP_502
---

# Runbook: Checkout Service Canary Rollback & Core Dump Capture

## Preserving Crash Forensics Before Rollback

Before terminating the last failing pod, copy any traceback or core dump from `/var/coredumps` or previous container logs so engineering can reproduce the null pointer input:
```bash
kubectl cp prod/$(kubectl get pod -n prod -l app=checkout-service -o jsonpath='{.items[0].metadata.name}'):/tmp/last_crash.trace ./crash.trace
```

## Canary Traffic Drain

If running an Argo Rollouts or Envoy canary split, shift 100% weight back to the stable ReplicaSet before aborting the rollout:
```bash
kubectl argo rollouts abort checkout-service -n prod
kubectl argo rollouts undo checkout-service -n prod
```

## Root Input Validation Hardening

Ensure optional checkout fields (`promo_code`, `discount_meta`, guest shipping metadata) have explicit `None` guards and schema validation tests in CI before re-deploying.

## Verification

Validate guest checkout synthetic smoke tests pass 100% on production after rollback completes.
