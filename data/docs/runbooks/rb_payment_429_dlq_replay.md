---
doc_title: Runbook: Payment Gateway Quota Recovery & Dead-Letter Replay
doc_type: runbook
service: payment-service
error_codes: PAYMENT_429_RATE_LIMIT, HTTP_429
---

# Runbook: Payment Gateway Quota Recovery & Dead-Letter Replay

## Preventing Duplicate Charges During Replay

After stabilizing `PAYMENT_429_RATE_LIMIT`, queued payment authorizations remain in the dead-letter queue (DLQ). Verify every message carries a deterministic `idempotency_key` before replaying to avoid double-charging customers.

## Rate-Controlled DLQ Replay

Replay queued transactions at a throttled rate (max 150 req/min) so the replay does not re-trigger `HTTP 429`:
```bash
kubectl exec -n prod deploy/payment-service -- python -m payment.cli replay-dlq --rate-limit 150 --dry-run
kubectl exec -n prod deploy/payment-service -- python -m payment.cli replay-dlq --rate-limit 150
```

## Circuit Breaker Policy

Configure adaptive token-bucket rate limiting locally (`1,000 req/min` ceiling) and exponential backoff with full jitter (`min(30s, base * 2^attempt)`).

## Reconciliation Check

Cross-check DLQ drain count against PSP settlement webhooks to ensure zero stuck `PENDING` orders.
