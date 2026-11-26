---
title: Incident Response Copilot
emoji: 🚨
colorFrom: blue
colorTo: slate
sdk: docker
app_port: 7860
pinned: false
---

# Incident Response Copilot (Production Agentic RAG)

An enterprise-grade SRE **Agentic RAG** incident copilot built with Python, **Google Gemini** (`google-genai`), **Embedded SQLite (`FTS5` + `float32` cosine vectors)**, **Parameterized Typed Telemetry Tools + `sqlglot` AST SQL Guardrails**, **MCP (`MCPServer`)**, and **FastAPI + Air-Gapped Local UI (SSE Streaming)** — engineered for zero-GPU, zero-paid-cloud-DB environments and ready for **Hugging Face Spaces (Docker, port 7860)**.

---

## Architecture

```mermaid
flowchart TD
    UI["Air-Gapped Web UI (static/index.html + styles.css + app.js) / CLI"] -->|"POST /api/investigate/stream (SSE)"| API["FastAPI Backend (app/main.py + X-Request-ID + CSP + /metrics)"]
    API --> Agent["IncidentCopilotAgent (src/agent.py)"]
    Agent -->|"1. Triage Router"| LLM["Centralized Resilient LLM Client (src/llm_client.py: Retry + Fallback + DailyBudgetGuard)"]
    Agent -->|"2a. Parallel: Hybrid RAG"| Ret["src/retrieval.py (Dense + FTS5 RRF + Rerank)"]
    Agent -->|"2b. Parallel: Typed Telemetry (<5ms, 0 tok)"| Typed["src/telemetry_tool.py (get_recent_deployments, get_error_log_summary, get_metric_anomalies)"]
    Typed -->|"Ad-hoc Fallback"| Guard["src/sql_guard.py (sqlglot AST Allowlist + LIMIT 50 + ?mode=ro)"]
    Ret --> DB[("SQLite data/incident.db")]
    Typed --> DB
    Guard --> DB
    Agent -->|"3. Grounded Synthesis + Citation Check"| LLM
    LLM --> Cache[("SQLiteCache + DailyBudgetGuard (data/llm_cache.db)")]
    API -->|"Atomic Single-Use HIL Token"| MCP["src/mcp_server.py (draft_incident_notification)"]
```

### Core Engineering & Production Features
- **Hybrid Retrieval + Reranking:** Combines `numpy` `float32` cosine similarity with SQLite `FTS5` BM25 (`porter unicode61`) via Reciprocal Rank Fusion (`k=60`), followed by structured JSON reranking (`hybrid_rerank`).
- **Deterministic Typed Telemetry Tools + `sqlglot` AST Guardrail:** Prioritizes three parameterized read-only SQLite tools (`get_recent_deployments`, `get_error_log_summary`, `get_metric_anomalies` — `<5ms`, `0` LLM tokens, `100%` execution accuracy) exposed via MCP, falling back to `sqlglot` (`dialect="sqlite"`) AST-guarded Text-to-SQL (`SELECT`-only, strict table allowlist, `LIMIT 50` cap, URI `?mode=ro`, 3-second progress timeout) for ad-hoc queries.
- **Parallel Tool Execution & Real-Time SSE Streaming:** Executes runbook retrieval and telemetry queries concurrently via `ThreadPoolExecutor(max_workers=2)` and streams live stage progress (`triage` → `retrieval` & `telemetry` → `synthesis` → `complete`) over `POST /api/investigate/stream`.
- **Centralized LLM Resilience & Budget Guard:** `src/llm_client.py` enforces exponential backoff on transient `429`/`503` errors, automatic `FALLBACK_MODEL` failover, and a thread-safe SQLite-backed `DailyBudgetGuard` (`DAILY_BUDGET_USD`) circuit breaker.
- **Strict CSP & Air-Gapped Local Frontend:** Zero external CDN dependencies (`static/styles.css` + `static/app.js`), zero `.innerHTML` usage, and strict `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'` headers.
- **Production Observability & Supply-Chain CI:** Correlated `X-Request-ID` structured JSON logs, Prometheus-compatible `GET /metrics` (`investigations_total`, `sql_guard_blocked_total`, `citation_downgraded_total`, `llm_cost_usd_total`, `investigation_latency_ms`), and GitHub Actions CI running `ruff`, `bandit`, `pip-audit`, and `pytest`.

---

## Benchmark Results (Held-Out Split)

### Full Agentic RAG Ablation (`evals/run_full_eval.py --split held_out --limit 10 --no-item-cache`)

| Variant | Recall@5 | SQL Exec Acc | Schema Valid (%) | Citation Verified (%) | Faithfulness | Security Pass (%) | Avg Cost ($) | p95 Latency (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V0_baseline | 1.000 | **1.000** | 100.0% | 100.0% | 0.900 | 100.0% | $0.00079 | 221363.0 |
| V1_hybrid | 1.000 | **1.000** | 100.0% | 100.0% | **0.950** | 100.0% | $0.00081 | 149370.2 |
| V2_hybrid_rerank | 0.900 | **1.000** | 100.0% | 100.0% | 0.850 | 100.0% | $0.00130 | 266293.0 |
| **V3_optimized** | **1.000** | **1.000** | **100.0%** | **100.0%** | **0.900** | **100.0%** | **$0.00070** | **25154.8** |

> **Impact of Typed Telemetry + Parallel Execution + Resilience:** `SQL Exec Acc` jumped from `0.250` to **1.000 (100%)** across all four variants with zero SQL guardrail failures. On `V3_optimized`, average cost dropped to **$0.00070/incident** and p95 latency dropped **62.8%** (from `67.7s` to `25.2s`), while `call_genai_with_resilience` automatically recovered from live Gemini `503 UNAVAILABLE` demand spikes during evaluation. See [evals/results/ablation_summary.md](evals/results/ablation_summary.md) and [evals/results/failure_cases.md](evals/results/failure_cases.md).

### Retrieval Ablation (`evals/eval_retrieval.py --split held_out`, 20 cases)

| Variant | Mode | Recall@5 | MRR@5 | Exact-Code Recall@5 | Exact-Code MRR@5 | Avg Latency (ms) | p95 Latency (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| V0_dense | `dense` | 1.000 | 1.000 | 1.000 | 1.000 | 5.7 | 6.3 |
| V1_hybrid | `hybrid` | 0.967 | 1.000 | 1.000 | 1.000 | 8.1 | 8.6 |
| V2_hybrid_rerank | `hybrid_rerank` | 1.000 | 1.000 | 1.000 | 1.000 | 6982.3 | 11917.4 |

---

## Production Hardening, Security & Load Benchmarks

Verified deterministically in CI ([tests/test_enterprise_stress.py](tests/test_enterprise_stress.py)) and against a live Uvicorn TCP server:

- **105/105 Automated Tests PASS:** Full unit, contract, security, chaos, and concurrency test suite passing in `3.59s` with zero LLM API token cost.
- **SQLite Read-Only Concurrency Stress:** **480/480** concurrent telemetry queries across **32 threads** succeeded with **0 DB locks** (`p95 < 150ms`), alongside **240/240** concurrent WAL cache & atomic budget writes across **20 threads**.
- **Atomic HIL Token Replay Protection (TOCTOU):** Under a **20-thread simultaneous barrier race** using the same `approval_token`, **exactly 1** request succeeded (`200 OK`) and **19** were rejected (`403 Forbidden`), with bounded memory eviction (`MAX_PENDING_APPROVALS = 500`).
- **100% Red-Team SQLi / DoS Fuzzing Block Rate:** Blocked all **18** adversarial SQL vectors (`DROP`, `UNION`, `sqlite_master`, `PRAGMA`, `ATTACH`, `load_extension`, `WITH RECURSIVE`, `CROSS JOIN`, stacked queries), clamped excessive `LIMIT` values to `50`, sanitized CRLF `X-Request-ID` headers, and redacted secrets/destructive commands in synthesized outputs.
- **Live HTTP Load Test (Single Uvicorn Worker):** **300/300 OK** across 20 concurrent workers at **650.3 req/s** (`p50 = 30.6ms`, `p95 = 38.2ms`, `p99 = 41.0ms`) with strict CSP & security headers verified on every response.

---

## Quickstart (Local)

```bash
# 1. Create virtual environment and install dependencies
uv venv .venv
uv pip install --python .venv/bin/python -r requirements.txt

# 2. Configure environment variables
cp .env.example .env
# Edit .env and set GEMINI_API_KEY=... (optional: DAILY_BUDGET_USD=5.0, FALLBACK_MODEL=...)

# 3. Generate deterministic synthetic corpus, SQLite DB, and eval datasets
.venv/bin/python scripts/generate_data.py

# 4. Populate Gemini float32 embeddings (cached by SHA-256 in data/llm_cache.db)
.venv/bin/python -m src.ingestion --embed

# 5. Run full automated & enterprise stress test suite (105 tests, 0 API tokens)
.venv/bin/pytest -q

# 6. Launch the Web UI & API locally on port 7860
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 7860
```

Open **http://localhost:7860** (Prometheus metrics at `/metrics`, health check at `/health`).

### CLI & MCP Usage

```bash
# Single incident triage via CLI
.venv/bin/python scripts/run_cli.py --case-id GS-001 --mode hybrid_rerank --channel "#inc-ops"

# Run retrieval or full ablation evaluation
.venv/bin/python evals/eval_retrieval.py --split held_out
.venv/bin/python evals/run_full_eval.py --split held_out --limit 10

# Start MCP stdio server (search_runbooks, typed telemetry tools, query_telemetry, draft_incident_notification)
.venv/bin/python -m src.mcp_server
```

---

## Deploying to Hugging Face Spaces (Docker, Port 7860)

1. Create a new Space on Hugging Face using the **Docker** SDK (blank template).
2. Push this repository (or sync from GitHub). The included `Dockerfile`:
   - Runs as non-root `UID 1000`
   - Bundles all air-gapped local assets (`static/index.html`, `static/styles.css`, `static/app.js`)
   - Builds `data/incident.db` deterministically during `docker build` (`python scripts/generate_data.py`)
   - Exposes port `7860` with a built-in `/health` `HEALTHCHECK`
3. In **Settings → Variables and secrets**, configure:
   - **Secret:** `GEMINI_API_KEY` (required for live Gemini triage, synthesis, and embedding hydration)
   - **Variable / Secret:** `DAILY_BUDGET_USD` (recommended, e.g., `5.0` to enforce the daily spend circuit breaker)
   - **Optional Variables:** `TRIAGE_MODEL=gemini-3.1-flash-lite`, `SYNTHESIS_MODEL=gemini-3.1-flash-lite`, `FALLBACK_MODEL=`, `EMBEDDING_MODEL=gemini-embedding-001`
   - **Optional Secret:** `INCIDENT_WEBHOOK_URL` (leave unset for safe `mock_log` demo mode)
4. On startup, FastAPI's `lifespan` automatically hydrates any missing chunk embeddings using `GEMINI_API_KEY` and gracefully falls back to SQLite `FTS5` BM25 if embeddings are unavailable.
