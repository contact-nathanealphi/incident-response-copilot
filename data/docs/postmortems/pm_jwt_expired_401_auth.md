---
doc_title: Postmortem: Auth Gateway JWT_EXPIRED_401 Outage From Key Rotation & Clock Skew
doc_type: postmortem
service: auth-gateway
error_codes: JWT_EXPIRED_401, HTTP_401
---

# Postmortem: Auth Gateway JWT_EXPIRED_401 Outage From Key Rotation & Clock Skew

## Incident Summary

Between 11:15Z and 11:40Z on 2026-11-10, `auth-gateway` rejected up to 62% of internal RPC traffic with `JWT_EXPIRED_401` (`HTTP 401`) while `p95_latency_ms` remained ~25ms. No deployment triggered the failure (last deploy `v5.1.0` occurred > 60 hours earlier on 2026-11-07).

## Root Cause

Two infrastructure faults collided: an automated JWKS rotation dropped the previous `kid` before downstream 5-minute JWKS caches expired, and two `auth-gateway` worker nodes drifted +95.4s ahead on NTP after an unreachable upstream time server, causing 60s service JWTs to fail validation instantly.

## Remediation

SRE restored the grace-period JWKS key, ran `chronyc -a makestep` to sync node clocks, and refreshed `auth-gateway` JWKS cache. Full service health returned by 11:40Z.

## Action Items

1. Enforce a mandatory 24-hour dual-key overlap in automated JWKS rotation.
2. Alert when any Kubernetes node NTP offset exceeds 500ms.
3. Refresh JWKS cache asynchronously on unknown `kid` with rate-limited singleflight lookup.
