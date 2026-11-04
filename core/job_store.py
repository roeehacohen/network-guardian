"""Persistent controller-side job storage for endpoint actions."""

from __future__ import annotations

from datetime import datetime, UTC
from pathlib import Path
import uuid
from typing import Optional, List

from sqlmodel import Session, select, create_engine, SQLModel
from models.database import EndpointJobModel, EndpointJobResultModel, create_db_engine, init_db
from models.entities import EndpointJob, EndpointJobResult


JOB_STATUS_PENDING = "pending"
JOB_STATUS_RUNNING = "running"
JOB_STATUS_COMPLETED = "completed"
JOB_STATUS_FAILED = "failed"
APPROVAL_NOT_REQUIRED = "not_required"
APPROVAL_PENDING = "pending"
APPROVAL_APPROVED = "approved"
APPROVAL_REJECTED = "rejected"


class EndpointJobStore:
    """Persist endpoint jobs and results in a relational database."""

    def __init__(self, db_url: str = "sqlite:///network_guardian.db") -> None:
        self.engine = create_db_engine(db_url)
        init_db(self.engine)

    def create_job(
        self,
        *,
        device_uid: str,
        job_type: str,
        requested_by: str,
        request_payload: dict[str, object] | None = None,
        requires_approval: bool = False,
        agent_id: str | None = None,
    ) -> EndpointJob:
        """Create and persist a new endpoint job."""
        now = self._timestamp()
        job_id = str(uuid.uuid4())

        job_db = EndpointJobModel(
            job_id=job_id,
            device_uid=device_uid,
            job_type=job_type,
            status=JOB_STATUS_PENDING,
            approval_status=APPROVAL_PENDING if requires_approval else APPROVAL_NOT_REQUIRED,
            requested_by=requested_by,
            created_at=now,
            updated_at=now,
            request_payload=dict(request_payload or {}),
            agent_id=agent_id,
        )

        with Session(self.engine) as session:
            session.add(job_db)
            session.commit()
            session.refresh(job_db)

        return self._to_entity(job_db)

    def list_jobs(self) -> list[EndpointJob]:
        """Return all persisted jobs, newest last."""
        with Session(self.engine) as session:
            statement = select(EndpointJobModel).order_by(EndpointJobModel.created_at)
            results = session.exec(statement).all()
            return [self._to_entity(job) for job in results]

    def get_job(self, job_id: str) -> EndpointJob | None:
        """Return one job by ID if present."""
        with Session(self.engine) as session:
            job = session.get(EndpointJobModel, job_id)
            return self._to_entity(job) if job else None

    def update_job(
        self,
        job_id: str,
        *,
        status: str | None = None,
        approval_status: str | None = None,
        approved_by: str | None = None,
        error_message: str | None = None,
    ) -> EndpointJob | None:
        """Update one job in-place and persist the modified record."""
        with Session(self.engine) as session:
            job_db = session.get(EndpointJobModel, job_id)
            if not job_db:
                return None

            if status:
                job_db.status = status
            if approval_status:
                job_db.approval_status = approval_status
            if approved_by is not None:
                job_db.approved_by = approved_by
            if error_message is not None:
                job_db.error_message = error_message

            job_db.updated_at = self._timestamp()
            session.add(job_db)
            session.commit()
            session.refresh(job_db)
            return self._to_entity(job_db)

    def record_result(
        self,
        *,
        job_id: str,
        device_uid: str,
        success: bool,
        output: dict[str, object] | None = None,
        error_message: str | None = None,
    ) -> EndpointJobResult:
        """Persist or replace the execution result for a job."""
        result_db = EndpointJobResultModel(
            job_id=job_id,
            device_uid=device_uid,
            success=success,
            completed_at=self._timestamp(),
            output=dict(output or {}),
            error_message=error_message,
        )

        with Session(self.engine) as session:
            session.merge(result_db)
            session.commit()

        return EndpointJobResult(
            job_id=job_id,
            device_uid=device_uid,
            success=success,
            completed_at=result_db.completed_at,
            output=result_db.output,
            error_message=error_message,
        )

    def get_result(self, job_id: str) -> EndpointJobResult | None:
        """Return the stored result for one job, if present."""
        with Session(self.engine) as session:
            result_db = session.get(EndpointJobResultModel, job_id)
            if not result_db:
                return None
            return EndpointJobResult(
                job_id=result_db.job_id,
                device_uid=result_db.device_uid,
                success=result_db.success,
                completed_at=result_db.completed_at,
                output=result_db.output,
                error_message=result_db.error_message,
            )

    @staticmethod
    def _to_entity(job_db: EndpointJobModel) -> EndpointJob:
        return EndpointJob(
            job_id=job_db.job_id,
            device_uid=job_db.device_uid,
            job_type=job_db.job_type,
            status=job_db.status,
            approval_status=job_db.approval_status,
            requested_by=job_db.requested_by,
            created_at=job_db.created_at,
            updated_at=job_db.updated_at,
            request_payload=job_db.request_payload,
            agent_id=job_db.agent_id,
            approved_by=job_db.approved_by,
            error_message=job_db.error_message,
        )

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
