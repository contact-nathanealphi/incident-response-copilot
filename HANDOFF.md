# HANDOFF — Incident Response Copilot

- **Status:** Phase 1 (Sprints 1–5) & Phase 2 (Web UI + FastAPI + Docker HF Spaces) complete, P0+P1 security-hardened, and verified (`pytest`: 81 passed). Full `held_out` ablation (20 cases) locked in `evals/results/ablation_summary.md` (`Recall@5=1.000`, `Schema/Citation/Security=100%`, `Faithfulness=0.900–0.925`, `SQL Exec Acc=0.250`).
- **Git:** Not initialized (`not a git repo`; `.gitignore` & `.dockerignore` exclude `.env`, `data/*.db`, `.venv/`).
- **Models:** Configured for `gemini-3.1-flash-lite` (triage/synthesis) + `gemini-embedding-001` (72 chunks embedded & cached in `data/llm_cache.db`).

## Key Files
- Core (`src/`): `config.py`, `db.py`, `ingestion.py`, `retrieval.py`, `sql_guard.py`, `telemetry_tool.py`, `schemas.py`, `mcp_server.py`, `agent.py`, `cache_and_metrics.py`
- Web & Deploy: `app/main.py` (lifespan embed bootstrap, rate limiter, HIL `approval_token`, `/health`, security headers), `static/index.html` (zero `.innerHTML`), `Dockerfile` (non-root UID 1000, port 7860), `.github/workflows/ci.yml`, `README.md`
- Data, Evals & Tests: `scripts/generate_data.py`, `scripts/run_cli.py`, `evals/{golden_set.json,adversarial_set.json,eval_retrieval.py,run_full_eval.py}`, `tests/` (6 files, 81 tests)

## Blockers / Notes
- A stale `uvicorn` process from an earlier session may still hold port `7860` on host; run `pkill -f "uvicorn app.main:app"` before starting locally on `7860`.
- `SQL Exec Acc` is `0.250` because free-form SQL from `gemini-3.1-flash-lite` can trigger strict `sql_guard` `CROSS JOIN` / `> 6` table limits.

## Next Steps (1–3)
1. Optional corporate Quick Win: add deterministic typed telemetry tools (`get_recent_deployments`, `get_error_log_summary`, `get_metric_anomalies`) + parallel tool execution to raise `SQL Exec Acc` toward `~0.95+`.
2. Initialize Git (`git init`), verify `.env` & `*.db` are ignored, and deploy to Hugging Face Spaces (Docker SDK, set `GEMINI_API_KEY` in Space Secrets).
3. Optional polish: replace Tailwind CDN with local CSS bundle + add `ruff`/`bandit`/`pip-audit` to `.github/workflows/ci.yml`.
