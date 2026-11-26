---
doc_title: Postmortem: Payment Service 429 Retry Storm Without Exponential Backoff
doc_type: postmortem
service: payment-service
error_codes: PAYMENT_429_RATE_LIMIT, HTTP_429
---

# Postmortem: Payment Service 429 Retry Storm Without Exponential Backoff

## Incident Summary

Between 10:42Z and 11:05Z on 2026-11-10, `payment-service` suffered `PAYMENT_429_RATE_LIMIT` failures (up to 48% error rate, 3400ms p95 latency) following the 10:35Z deploy of `v2.9.5` (`dep-pay-20261110-01`).

## Root Cause

`v2.9.5` increased payment gateway retry attempts from 2 to 10 without exponential backoff or jitter and ignored the acquirer's `Retry-After` header. A brief transient blip caused synchronized retries that multiplied outbound traffic 8x, sustaining an ongoing `HTTP 429` retry storm.

## Remediation

On-call rolled back `payment-service` to `v2.9.4`, cleared the rate-limit backoff window, and throttled DLQ replay at 150 req/min.

## Action Items

1. Enforce jittered exponential backoff and mandatory `Retry-After` parsing in the shared HTTP client.
2. Add client-side token-bucket limiter below PSP quota.
3. Alert when retry amplification ratio (`outbound_calls / incoming_requests`) exceeds 1.3.
