from __future__ import annotations

import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.action_manager import ActionManager  # noqa: E402
from core.device_tracker import DeviceProfile  # noqa: E402
from core.job_store import APPROVAL_APPROVED, APPROVAL_PENDING, JOB_STATUS_COMPLETED, JOB_STATUS_FAILED, JOB_STATUS_PENDING  # noqa: E402
from models.entities import RemediationRequest  # noqa: E402


class FakeEndpointDriver:
    def __init__(self, scan_findings=None, remediation_success: bool = True) -> None:
        self.scan_findings = list(scan_findings or [])
        self.remediation_success = remediation_success
        self.last_error_message = None

    def trigger_scan(self, profile: DeviceProfile):
        self.last_error_message = None
        return list(self.scan_findings)

    def remediate_threat(self, threat_info: dict):
        self.last_error_message = None if self.remediation_success else "remediation failed"
        return self.remediation_success


def test_action_manager_records_scan_jobs(tmp_path: Path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text("{}", encoding="utf-8")
    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))
    manager.endpoint_driver = FakeEndpointDriver(scan_findings=[{"type": "TEST_FINDING"}])

    profile = DeviceProfile(uid="device-1")
    profile.ips.add("192.168.1.10")
    profile.macs.add("aa:bb:cc:dd:ee:ff")

    job = manager.submit_endpoint_scan(profile, requires_approval=True)
    blocked = manager.execute_job(job.job_id)
    pending_job = manager.get_job_status(job.job_id)
    approved = manager.approve_job(job.job_id, "alice")
    success = manager.execute_job(job.job_id)

    assert blocked is False
    assert pending_job is not None
    assert pending_job.approval_status == APPROVAL_PENDING
    assert approved is not None
    assert approved.approval_status == APPROVAL_APPROVED
    assert success is True

    jobs = manager.list_jobs()
    assert len(jobs) == 1
    assert jobs[0].device_uid == "device-1"
    assert jobs[0].job_type == "scan_endpoint"
    assert jobs[0].status == JOB_STATUS_COMPLETED

    result = manager.job_store.get_result(jobs[0].job_id)
    assert result is not None
    assert result.output["finding_count"] == 1


def test_action_manager_records_remediation_jobs_and_approval(tmp_path: Path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text("{}", encoding="utf-8")
    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))
    manager.endpoint_driver = FakeEndpointDriver(remediation_success=False)

    request = RemediationRequest(
        action="remediate_threat",
        target_device_uid="device-2",
        reason="manual review",
        parameters={"pid": 42},
        requires_approval=True,
    )
    job = manager.submit_remediation_request(request, requested_by="analyst")
    blocked = manager.execute_job(job.job_id)
    pending_job = manager.get_job_status(job.job_id)
    approved = manager.approve_job(job.job_id, "alice")
    success = manager.execute_job(job.job_id)

    assert blocked is False
    assert pending_job is not None
    assert pending_job.status == JOB_STATUS_PENDING
    assert approved is not None
    assert approved.approval_status == APPROVAL_APPROVED
    assert success is False

    jobs = manager.list_jobs()
    failed_jobs = [item for item in jobs if item.status == JOB_STATUS_FAILED]
    assert failed_jobs
    assert any(item.device_uid == "device-2" for item in failed_jobs)

    reloaded = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))
    assert reloaded.get_job_status(job.job_id).status == JOB_STATUS_FAILED
    assert reloaded.get_job_result(job.job_id).success is False


def test_action_manager_rejects_remediation_without_identifier(tmp_path: Path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text("{}", encoding="utf-8")
    manager = ActionManager(config_path=str(config_path), logger=logging.getLogger("test"))

    success = manager.remediate_threat({"reason": "missing target"})

    assert success is False
    assert manager.list_jobs() == []
