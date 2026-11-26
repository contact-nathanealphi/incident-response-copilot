---
doc_title: Runbook: PAYMENT_429_RATE_LIMIT Circuit Breaker & Backoff Enforcement
doc_type: runbook
service: payment-service
error_codes: PAYMENT_429_RATE_LIMIT, HTTP_429
---

# Runbook: PAYMENT_429_RATE_LIMIT Circuit Breaker & Backoff Enforcement

## Symptoms and Traffic Amplification

`payment-service` reports `PAYMENT_429_RATE_LIMIT` (`HTTP 429 Too Many Requests` from the external payment acquirer PSP) alongside surging `p95_latency_ms` (> 2500ms) and elevated CPU (~75–80%) caused by tight synchronous retry loops without exponential backoff.

## Inspection Commands

Inspect outbound retry multiplier, recent deployments, and `Retry-After` headers:
```bash
kubectl logs -n prod -l app=payment-service --tail=100 | grep -E '429|retry attempt'
kubectl rollout history deployment/payment-service -n prod
```

## Immediate Remediation

1. Roll back any recent deploy that increased retry count or removed backoff jitter (`kubectl rollout undo deployment/payment-service -n prod`).
2. Trip the outbound payment circuit breaker / cap retries (`PAYMENT_MAX_RETRIES=2`, `PAYMENT_RETRY_BACKOFF_MS=1000`, honor `Retry-After`) so outbound RPS drops below the PSP's 1,200 req/min quota.
3. Shed non-urgent background capture jobs to preserve quota for live checkout authorizations.

## Verification

Confirm outbound PSP request rate falls under 70% of quota, HTTP 429 responses clear, and `p95_latency_ms` drops below 250ms.
