"""Centralized configuration loaded from environment variables and .env."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    """Application paths and Gemini model configuration."""

    project_root: Path
    data_dir: Path
    docs_dir: Path
    db_path: Path
    evals_dir: Path
    gemini_api_key: str = field(repr=False)
    triage_model: str
    synthesis_model: str
    embedding_model: str
    cache_db_path: Path = field(default=PROJECT_ROOT / "data" / "llm_cache.db")
    eval_results_dir: Path = field(default=PROJECT_ROOT / "evals" / "results")
    triage_input_cost_per_1m: float = 0.15
    triage_output_cost_per_1m: float = 0.60
    synthesis_input_cost_per_1m: float = 1.25
    synthesis_output_cost_per_1m: float = 10.00
    embedding_cost_per_1m: float = 0.15
    incident_webhook_url: str = field(default="", repr=False)
    langfuse_public_key: str = ""
    langfuse_secret_key: str = field(default="", repr=False)
    langfuse_host: str = "https://cloud.langfuse.com"
    fallback_model: str = ""
    daily_budget_usd: float = 5.0
    llm_max_retries: int = 3
    llm_retry_base_sec: float = 1.0

    def require_api_key(self) -> str:
        """Return the configured Gemini API key or raise if absent."""
        if not self.gemini_api_key:
            raise ValueError("GEMINI_API_KEY is not set in environment or .env")
        return self.gemini_api_key

    def estimate_cost_usd(
        self,
        model: str,
        input_tokens: int,
        output_tokens: int = 0,
    ) -> float:
        """Estimate USD cost for a model call from configured per-1M token rates."""
        if model == self.embedding_model or "embedding" in model:
            return (max(0, input_tokens) / 1_000_000.0) * self.embedding_cost_per_1m
        if model == self.triage_model:
            in_cost = (max(0, input_tokens) / 1_000_000.0) * self.triage_input_cost_per_1m
            out_cost = (max(0, output_tokens) / 1_000_000.0) * self.triage_output_cost_per_1m
            return in_cost + out_cost
        if model == self.synthesis_model:
            in_cost = (max(0, input_tokens) / 1_000_000.0) * self.synthesis_input_cost_per_1m
            out_cost = (max(0, output_tokens) / 1_000_000.0) * self.synthesis_output_cost_per_1m
            return in_cost + out_cost
        if "flash" in model:
            in_cost = (max(0, input_tokens) / 1_000_000.0) * self.triage_input_cost_per_1m
            out_cost = (max(0, output_tokens) / 1_000_000.0) * self.triage_output_cost_per_1m
            return in_cost + out_cost
        in_cost = (max(0, input_tokens) / 1_000_000.0) * self.synthesis_input_cost_per_1m
        out_cost = (max(0, output_tokens) / 1_000_000.0) * self.synthesis_output_cost_per_1m
        return in_cost + out_cost


def _float_env(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    return float(raw) if raw else default


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    return int(raw) if raw else default


def load_settings(
    project_root: Path | None = None,
    load_env_file: bool = True,
) -> Settings:
    """Load runtime settings from optional .env file and process environment."""
    root = (project_root or PROJECT_ROOT).resolve()
    if load_env_file:
        load_dotenv(root / ".env", override=False)

    data_dir = root / "data"
    evals_dir = root / "evals"
    return Settings(
        project_root=root,
        data_dir=data_dir,
        docs_dir=data_dir / "docs",
        db_path=data_dir / "incident.db",
        evals_dir=evals_dir,
        gemini_api_key=os.environ.get("GEMINI_API_KEY", "").strip(),
        triage_model=os.environ.get("TRIAGE_MODEL", "gemini-3.1-flash-lite").strip(),
        synthesis_model=os.environ.get("SYNTHESIS_MODEL", "gemini-3.1-flash-lite").strip(),
        embedding_model=os.environ.get("EMBEDDING_MODEL", "gemini-embedding-001").strip(),
        cache_db_path=data_dir / "llm_cache.db",
        eval_results_dir=evals_dir / "results",
        triage_input_cost_per_1m=_float_env("TRIAGE_INPUT_COST_PER_1M", 0.15),
        triage_output_cost_per_1m=_float_env("TRIAGE_OUTPUT_COST_PER_1M", 0.60),
        synthesis_input_cost_per_1m=_float_env("SYNTHESIS_INPUT_COST_PER_1M", 1.25),
        synthesis_output_cost_per_1m=_float_env("SYNTHESIS_OUTPUT_COST_PER_1M", 10.00),
        embedding_cost_per_1m=_float_env("EMBEDDING_COST_PER_1M", 0.15),
        incident_webhook_url=os.environ.get("INCIDENT_WEBHOOK_URL", "").strip(),
        langfuse_public_key=os.environ.get("LANGFUSE_PUBLIC_KEY", "").strip(),
        langfuse_secret_key=os.environ.get("LANGFUSE_SECRET_KEY", "").strip(),
        langfuse_host=os.environ.get("LANGFUSE_HOST", "https://cloud.langfuse.com").strip(),
        fallback_model=os.environ.get("FALLBACK_MODEL", "").strip(),
        daily_budget_usd=_float_env("DAILY_BUDGET_USD", 5.0),
        llm_max_retries=_int_env("LLM_MAX_RETRIES", 3),
        llm_retry_base_sec=_float_env("LLM_RETRY_BASE_SEC", 1.0),
    )


settings = load_settings()
