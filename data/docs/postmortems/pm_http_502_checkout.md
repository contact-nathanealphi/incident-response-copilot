---
doc_title: Postmortem: Checkout Service HTTP 502 Null Pointer Crash in v4.3.1
doc_type: postmortem
service: checkout-service
error_codes: HTTP_502_UPSTREAM_CRASH, HTTP_502
---

# Postmortem: Checkout Service HTTP 502 Null Pointer Crash in v4.3.1

## Incident Summary

At 10:06Z on 2026-11-10, four minutes after `v4.3.1` (`dep-chk-20261110-01`) rolled out at 10:02Z, `checkout-service` began returning `HTTP_502_UPSTREAM_CRASH` (`HTTP 502`) on up to 55% of requests.

## Root Cause Analysis

A refactored promo discount parser in `v4.3.1` accessed `.promo_code.strip()` directly without checking for `None` on guest checkout payloads where `promo_code` is omitted. The unhandled exception/C-extension abort killed worker processes mid-request, causing Envoy to emit 502 Bad Gateway.

## Timeline and Recovery

10:02Z `v4.3.1` deployed -> 10:06Z 502 surge triggered PagerDuty -> 10:19Z core trace isolated null pointer in `promo_parser` -> 10:22Z rolled back to `v4.3.0` -> 10:28Z full recovery.

## Action Items

1. Add Pydantic strict optional field tests covering guest checkout with `promo_code: null`.
2. Configure automated canary abort when 5xx exceeds 2% over 2 minutes.
3. Isolate worker request exceptions in ASGI middleware so malformed payloads return HTTP 400/500 cleanly without crashing the worker process.
