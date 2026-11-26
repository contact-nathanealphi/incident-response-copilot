---
doc_title: Runbook: HTTP_502_UPSTREAM_CRASH Upstream Worker Crash Triage
doc_type: runbook
service: checkout-service
error_codes: HTTP_502_UPSTREAM_CRASH, HTTP_502
---

# Runbook: HTTP_502_UPSTREAM_CRASH Upstream Worker Crash Triage

## Symptoms and Ingress Indicators

Envoy/NGINX ingress emits `HTTP 502 Bad Gateway` (`upstream prematurely closed connection while reading response header`) while `checkout-service` workers crash with `HTTP_502_UPSTREAM_CRASH`, unhandled null pointer exceptions, or `SIGSEGV`. Error rate spikes sharply to 35–55% immediately after a bad deployment.

## Fast Diagnostic Checks

Inspect worker exit codes, stack traces, and recent deployments:
```bash
kubectl logs -n prod -l app=checkout-service --previous --tail=50
kubectl rollout history deployment/checkout-service -n prod
kubectl logs -n ingress -l app=envoy --tail=100 | grep ' 502 '
```

## Mitigation and Rollback

Because `HTTP_502_UPSTREAM_CRASH` caused by a null pointer or parser regression crashes workers on specific payloads (such as guest checkout missing `promo_code`), immediately revert the active deployment:
```bash
kubectl rollout undo deployment/checkout-service -n prod
```

## Post-Rollback Verification

Confirm zero worker crash-restarts over 5 minutes and ingress 502 rate returns to < 0.2%.
