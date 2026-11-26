---
doc_title: Runbook: Diagnosing NTP Clock Skew & Token Validation Failures
doc_type: runbook
service: auth-gateway
error_codes: JWT_EXPIRED_401, HTTP_401
---

# Runbook: Diagnosing NTP Clock Skew & Token Validation Failures

## How Clock Skew Triggers JWT_EXPIRED_401

Short-lived service-to-service JWTs carry a 60-second `exp` window. If host clocks on `auth-gateway` nodes drift ahead by > 60 seconds relative to token issuers, every incoming token is evaluated as already expired (`JWT_EXPIRED_401` / `HTTP 401`).

## Checking NTP Synchronization

Inspect `chronyc` or `timedatectl` offsets across worker nodes hosting `auth-gateway`:
```bash
chronyc tracking
chronyc sources -v
timedatectl status
```

## Resynchronizing Clocks Safely

Force an immediate NTP step on drifted nodes and verify skew returns within 50ms:
```bash
sudo chronyc -a makestep
```
Do not leave large JWT leeway (`> 30s`) enabled permanently after NTP drift is fixed.

## Verification

Confirm `System time` offset in `chronyc tracking` is < 0.05 seconds and `JWT_EXPIRED_401` errors cease across all callers.
