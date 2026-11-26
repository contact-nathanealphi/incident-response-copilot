# Failure Cases Analysis (Top 5 Worst Records)

## 1. [V2_hybrid_rerank] GS-023 (`catalog-service` / `REDIS_ECONNREFUSED`)
- **Alert:** [Alertmanager] Sudden catalog-service latency surge (2.4s) with 1,400+ concurrent uncached origin queries per second.
- **Metrics:** Recall@5=0.000, SQL OK=True, Schema Valid=True, Citation Verified=True, Faithfulness=0.50
- **Failure Reason / Judge Note:** The report accurately identifies the service performance degradation (latency, CPU, error rate) based on the telemetry data. However, it includes a specific claim that the incident was driven by '1,400+ concurrent uncached origin queries per second,' which is not supported by any of the provided telemetry rows or retrieved chunks.

## 2. [V3_optimized] GS-014 (`inventory-service` / `DB_POOL_EXHAUSTED`)
- **Alert:** [API Gateway] Stock reservation calls to inventory-service failing with DB_POOL_EXHAUSTED and 5s timeouts around 09:10Z.
- **Metrics:** Recall@5=1.000, SQL OK=True, Schema Valid=True, Citation Verified=True, Faithfulness=0.50
- **Failure Reason / Judge Note:** The incident summary claims the incident started at 09:10Z, but the provided telemetry logs show the first error occurred at 08:58:08Z. The rest of the report is faithful to the provided evidence.

## 3. [V1_hybrid] GS-015 (`inventory-service` / `DB_POOL_EXHAUSTED`)
- **Alert:** [PagerDuty] High DB wait queue in inventory-service: 84 threads blocked acquiring Hikari connection.
- **Metrics:** Recall@5=1.000, SQL OK=True, Schema Valid=True, Citation Verified=True, Faithfulness=0.50
- **Failure Reason / Judge Note:** The report claims the incident resulted in '84 blocked threads', but this specific number is not present in the provided telemetry or chunks. Additionally, the remediation step to 'Implement a trigram index' is a logical suggestion but is not explicitly listed as a performed remediation step in the provided evidence.

## 4. [V0_baseline] GS-008 (`order-service` / `OOMKilled`)
- **Alert:** [Alertmanager] order-service heap & RSS growth +180MB/min starting shortly after 08:15Z release.
- **Metrics:** Recall@5=1.000, SQL OK=True, Schema Valid=True, Citation Verified=True, Faithfulness=0.50
- **Failure Reason / Judge Note:** The report claims the memory growth rate was +180MB/min and that the deployment occurred at 08:15Z. Neither of these specific details is supported by the provided retrieved_chunks or telemetry_rows.

## 5. [V0_baseline] GS-015 (`inventory-service` / `DB_POOL_EXHAUSTED`)
- **Alert:** [PagerDuty] High DB wait queue in inventory-service: 84 threads blocked acquiring Hikari connection.
- **Metrics:** Recall@5=1.000, SQL OK=True, Schema Valid=True, Citation Verified=True, Faithfulness=0.50
- **Failure Reason / Judge Note:** The report claims the incident resulted in '84 blocked threads', but this specific number is not present in the provided telemetry or retrieved chunks. All other claims are supported by the evidence.
