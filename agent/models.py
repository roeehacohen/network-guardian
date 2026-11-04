"""Data models for the Network Guardian endpoint agent using Pydantic."""

from __future__ import annotations

from typing import Any, Dict, Optional
from pydantic import BaseModel, Field


class AgentJobRequest(BaseModel):
    """One job request sent from the controller to the endpoint agent."""

    job_type: str = Field(..., min_length=1)
    parameters: Dict[str, Any] = Field(default_factory=dict)


class AgentExecutionResult(BaseModel):
    """Structured result returned by the endpoint agent."""

    success: bool
    output: Dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = None
