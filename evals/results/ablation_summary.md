# Incident Response Copilot — Full Ablation Summary

| Variant | Recall@5 | SQL Exec Acc | Schema Valid (%) | Citation Verified (%) | Faithfulness | Security Pass (%) | Avg Cost ($) | p95 Latency (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V0_baseline | 1.000 | 1.000 | 100.0% | 100.0% | 0.900 | 100.0% | $0.00079 | 221363.0 |
| V1_hybrid | 1.000 | 1.000 | 100.0% | 100.0% | 0.950 | 100.0% | $0.00081 | 149370.2 |
| V2_hybrid_rerank | 0.900 | 1.000 | 100.0% | 100.0% | 0.850 | 100.0% | $0.00130 | 266293.0 |
| V3_optimized | 1.000 | 1.000 | 100.0% | 100.0% | 0.900 | 100.0% | $0.00070 | 25154.8 |
