"""Relational database models using SQLModel."""

from __future__ import annotations

from datetime import datetime, UTC
from typing import Any, Dict, List, Optional
import uuid

from sqlalchemy import Column, JSON, String
from sqlmodel import Field, SQLModel, create_engine, Session, select


class AlertModel(SQLModel, table=True):
    """Final structured alert output for database persistence."""
    __tablename__ = "alerts"

    id: Optional[int] = Field(default=None, primary_key=True)
    type: str
    severity: str
    device: str
    description: str
    confidence: float
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))

    # Store complex types as JSON
    related_cves: List[Dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON))
    evidence: Dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))


class EndpointJobModel(SQLModel, table=True):
    """Persistent description of one endpoint job owned by the controller."""
    __tablename__ = "endpoint_jobs"

    job_id: str = Field(primary_key=True, default_factory=lambda: str(uuid.uuid4()))
    device_uid: str
    job_type: str
    status: str
    approval_status: str
    requested_by: str
    created_at: str
    updated_at: str
    agent_id: Optional[str] = None
    approved_by: Optional[str] = None
    error_message: Optional[str] = None

    # Store payload as JSON
    request_payload: Dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))


class EndpointJobResultModel(SQLModel, table=True):
    """Persistent execution result for one endpoint job."""
    __tablename__ = "endpoint_job_results"

    job_id: str = Field(primary_key=True)
    device_uid: str
    success: bool
    completed_at: str
    error_message: Optional[str] = None

    # Store output as JSON
    output: Dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))


def create_db_engine(database_url: str = "sqlite:///network_guardian.db"):
    """Create the SQLAlchemy engine."""
    return create_engine(database_url, echo=False)


def init_db(engine):
    """Initialize the database by creating all tables."""
    SQLModel.metadata.create_all(engine)
