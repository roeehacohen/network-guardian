from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.job_store import APPROVAL_APPROVED, EndpointJobStore, JOB_STATUS_COMPLETED, JOB_STATUS_RUNNING


def test_job_store_persists_jobs_and_results(tmp_path: Path) -> None:
    store = EndpointJobStore(f"sqlite:///{tmp_path / 'jobs.db'}")

    job = store.create_job(
        device_uid="device-123",
        job_type="scan_endpoint",
        requested_by="tester",
        request_payload={"action": "scan_endpoint"},
        requires_approval=False,
    )
    store.update_job(job.job_id, status=JOB_STATUS_RUNNING)
    store.record_result(
        job_id=job.job_id,
        device_uid=job.device_uid,
        success=True,
        output={"finding_count": 2},
    )
    store.update_job(job.job_id, status=JOB_STATUS_COMPLETED, approval_status=APPROVAL_APPROVED, approved_by="alice")

    reloaded = EndpointJobStore(f"sqlite:///{tmp_path / 'jobs.db'}")
    saved_job = reloaded.get_job(job.job_id)
    saved_result = reloaded.get_result(job.job_id)

    assert saved_job is not None
    assert saved_job.status == JOB_STATUS_COMPLETED
    assert saved_job.approval_status == APPROVAL_APPROVED
    assert saved_job.approved_by == "alice"

    assert saved_result is not None
    assert saved_result.success is True
    assert saved_result.output["finding_count"] == 2
