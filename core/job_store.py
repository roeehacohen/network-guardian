"""Persistent controller-side job storage for endpoint actions."""

from __future__ import annotations

from datetime import datetime, UTC
import uuid

from sqlalchemy import update
from sqlmodel import Session, select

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

    def approve(self, job_id: str, approved_by: str) -> EndpointJob | None:
        """Only the first decision for a pending request can change the approval."""
        with Session(self.engine) as session:
            session.execute(
                update(EndpointJobModel)
                .where(
                    EndpointJobModel.job_id == job_id,
                    EndpointJobModel.status == JOB_STATUS_PENDING,
                    EndpointJobModel.approval_status == APPROVAL_PENDING,
                )
                .values(
                    approval_status=APPROVAL_APPROVED,
                    approved_by=approved_by,
                    updated_at=self._timestamp(),
                )
            )
            session.commit()
        return self.get_job(job_id)

    def claim(self, job_id: str) -> bool:
        """Use a conditional write so independent workers cannot both start a job."""
        with Session(self.engine) as session:
            result = session.execute(
                update(EndpointJobModel)
                .where(
                    EndpointJobModel.job_id == job_id,
                    EndpointJobModel.status == JOB_STATUS_PENDING,
                    EndpointJobModel.approval_status.in_((APPROVAL_APPROVED, APPROVAL_NOT_REQUIRED)),
                )
                .values(status=JOB_STATUS_RUNNING, updated_at=self._timestamp(), error_message=None)
            )
            session.commit()
            return result.rowcount == 1

    def update_job(
        self,
        job_id: str,
        *,
        status: str | None = None,
        approval_status: str | None = None,
        approved_by: str | None = None,
        error_message: str | None = None,
    ) -> EndpointJob | None:
        """Legacy updates may annotate a job. Only claim and record_result advance it."""
        if status == JOB_STATUS_RUNNING:
            self.claim(job_id)
            return self.get_job(job_id)

        statement = update(EndpointJobModel).where(EndpointJobModel.job_id == job_id)
        if status is not None:
            statement = statement.where(EndpointJobModel.status == status)
        if approval_status is not None or approved_by is not None:
            statement = statement.where(
                EndpointJobModel.approval_status.in_((APPROVAL_PENDING, APPROVAL_NOT_REQUIRED))
            )
        values = {
            "approval_status": approval_status,
            "approved_by": approved_by,
            "error_message": error_message,
        }
        changes = {key: value for key, value in values.items() if value is not None}
        if changes:
            with Session(self.engine) as session:
                session.execute(statement.values(**changes, updated_at=self._timestamp()))
                session.commit()
        return self.get_job(job_id)

    def record_result(
        self,
        *,
        job_id: str,
        device_uid: str,
        success: bool,
        output: dict[str, object] | None = None,
        error_message: str | None = None,
    ) -> EndpointJobResult:
        """Commit terminal status and its single result in one transaction."""
        result_db = EndpointJobResultModel(
            job_id=job_id,
            device_uid=device_uid,
            success=success,
            completed_at=self._timestamp(),
            output=dict(output or {}),
            error_message=error_message,
        )

        with Session(self.engine, expire_on_commit=False) as session:
            changed = session.execute(
                update(EndpointJobModel)
                .where(
                    EndpointJobModel.job_id == job_id,
                    EndpointJobModel.status == JOB_STATUS_RUNNING,
                    EndpointJobModel.device_uid == device_uid,
                )
                .values(
                    status=JOB_STATUS_COMPLETED if success else JOB_STATUS_FAILED,
                    error_message=error_message,
                    updated_at=result_db.completed_at,
                )
            )
            if changed.rowcount != 1:
                raise ValueError("Only a running job can record its result")
            session.add(result_db)
            session.commit()

        return EndpointJobResult(
            job_id=job_id,
            device_uid=device_uid,
            success=success,
            completed_at=result_db.completed_at,
            output=result_db.output,
            error_message=error_message,
        )

    def get_results(self, job_ids: list[str]) -> dict[str, EndpointJobResult]:
        """Fetch results in bounded batches for the dashboard and its endpoint list."""
        results = {}
        with Session(self.engine) as session:
            for start in range(0, len(job_ids), 500):
                query = select(EndpointJobResultModel).where(
                    EndpointJobResultModel.job_id.in_(job_ids[start : start + 500])
                )
                for row in session.exec(query):
                    results[row.job_id] = EndpointJobResult(**row.model_dump())
        return results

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
