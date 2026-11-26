---
doc_title: Runbook: OOMKilled (Exit Code 137) Emergency Triage & Rollback
doc_type: runbook
service: order-service
error_codes: OOMKilled, EXIT_137
---

# Runbook: OOMKilled (Exit Code 137) Emergency Triage & Rollback

## Symptoms and Detection

Pods in `order-service` enter `CrashLoopBackOff` with termination reason `OOMKilled` and container `Exit Code 137` (SIGKILL from Linux cgroup OOM killer). Prometheus metric `container_memory_working_set_bytes` climbs monotonically in a sawtooth pattern above 90% of the 2048Mi limit, while `p95_latency_ms` spikes above 1000ms due to GC pauses before each pod kill.

## Immediate Triage Commands

Confirm the termination reason and check whether a recent deployment preceded the memory slope:
```bash
kubectl get pods -n prod -l app=order-service
kubectl describe pod -n prod -l app=order-service | grep -E 'Reason:|Exit Code:|Last State'
kubectl rollout history deployment/order-service -n prod
```

## Emergency Rollback Procedure

If a deployment occurred within 30 minutes of the memory ramp (for example `v2.14.0` introducing unbounded caching), immediately roll back before tuning memory limits:
```bash
kubectl rollout undo deployment/order-service -n prod
kubectl rollout status deployment/order-service -n prod --timeout=180s
```
If rollback is blocked, temporarily scale replicas (`kubectl scale deployment/order-service --replicas=8 -n prod`) to distribute memory pressure while isolating the leaking route.

## Verification Criteria

Confirm pod restart counts stop increasing for 10 consecutive minutes, `mem_pct` stabilizes below 65%, and `order-service` error rate returns under 1%.
