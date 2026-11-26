---
doc_title: Runbook: JWT_EXPIRED_401 Inter-Service Auth & JWKS Rotation Recovery
doc_type: runbook
service: auth-gateway
error_codes: JWT_EXPIRED_401, HTTP_401
---

# Runbook: JWT_EXPIRED_401 Inter-Service Auth & JWKS Rotation Recovery

## Symptoms and Fast-Reject Signature

`auth-gateway` returns `JWT_EXPIRED_401` (`HTTP 401 Unauthorized`) across inter-service calls while `error_rate_pct` spikes to 40–62%, yet `p95_latency_ms` stays abnormally low (18–35ms) because requests are rejected immediately at token verification. This issue is typically triggered by JWKS key rotation or NTP clock skew rather than an `auth-gateway` code deploy.

## JWKS and Token Diagnostics

Verify active signing key IDs (`kid`) against the cached JWKS endpoint and inspect token timestamps (`iat`, `exp`):
```bash
curl -s https://auth-gateway.internal/.well-known/jwks.json | jq '.keys[].kid'
kubectl logs -n prod -l app=auth-gateway --tail=80 | grep -E 'JWT_EXPIRED_401|kid|skew'
```

## Recovery Steps

1. Confirm both old and new signing keys remain published in `.well-known/jwks.json` during the overlap grace window.
2. Force-refresh JWKS caches on `auth-gateway` and downstream callers (`kubectl rollout restart deployment/auth-gateway -n prod` if cache TTL is stuck).
3. Synchronize drifted node clocks via `chronyc` and temporarily set `JWT_CLOCK_SKEW_LEEWAY_SEC=120` only until NTP stabilizes.

## Verification

Verify inter-service HTTP 401 error rate drops below 0.1% and JWKS `kid` cache matches the issuer's active key list.
