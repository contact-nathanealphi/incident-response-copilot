"""Pydantic v2 contracts for triage, grounded citations, traces, and incident reports."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator


class TriageResult(BaseModel):
    """Structured triage classification produced by the fast router model."""

    service: str
    error_code: str
    severity: Literal["P1", "P2", "P3"]
    needs_sql: bool
    needs_runbook: bool


class Citation(BaseModel):
    """Grounded citation linking a report claim to a retrieved knowledge chunk."""

    doc_title: str
    chunk_id: int
    quoted_snippet: str


class IncidentReport(BaseModel):
    """Final incident analysis report with mandatory citation grounding."""

    status: Literal["resolved_with_evidence", "insufficient_evidence"] = "resolved_with_evidence"
    incident_summary: str
    root_cause: str
    correlated_deployment: str | None = None
    remediation_steps: list[str] = Field(default_factory=list)
    citations: list[Citation] = Field(default_factory=list)
    confidence: Literal["high", "medium", "low"]
    recommended_action: str

    @model_validator(mode="after")
    def validate_citations_when_resolved(self) -> IncidentReport:
        if self.status != "insufficient_evidence" and len(self.citations) < 1:
            raise ValueError(
                "At least 1 citation is required when status is not 'insufficient_evidence'."
            )
        return self


class ToolTraceStep(BaseModel):
    """Per-step observability trace emitted during agent execution."""

    step_name: str
    tool_or_model: str
    args_summary: dict[str, Any] = Field(default_factory=dict)
    latency_ms: float
    input_tokens: int = 0
    output_tokens: int = 0
    estimated_cost_usd: float = 0.0
    cache_hit: bool = False
    success: bool = True
    error: str | None = None


class AgentRunResult(BaseModel):
    """Complete output of one IncidentCopilotAgent invocation."""

    triage: TriageResult
    report: IncidentReport
    trace: list[ToolTraceStep]
    retrieved_chunks: list[dict[str, Any]]
    telemetry_result: dict[str, Any] | None = None
    citation_verified: bool
    total_cost_usd: float
    total_latency_ms: float
