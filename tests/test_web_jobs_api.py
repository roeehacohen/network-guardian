from __future__ import annotations

from dataclasses import replace
from datetime import datetime, UTC
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from gui.web import create_app  # noqa: E402
from models.entities import EndpointJob, EndpointJobResult, RemediationRequest  # noqa: E402


class FakeActionManager:
    def __init__(self) -> None:
        self.jobs: dict[str, EndpointJob] = {}
        self.results: dict[str, EndpointJobResult] = {}
        self.counter = 0
        self.endpoint_driver = object()

    def submit_endpoint_scan(self, profile, requested_by: str = "web", *, requires_approval: bool = True) -> EndpointJob:
        self.counter += 1
        job = EndpointJob(
            job_id=f"job-{self.counter}",
            device_uid=profile.uid,
            job_type="scan_endpoint",
            status="pending",
            approval_status="pending" if requires_approval else "not_required",
            requested_by=requested_by,
            created_at=_timestamp(),
            updated_at=_timestamp(),
            request_payload={"ips": sorted(profile.ips), "macs": sorted(profile.macs)},
        )
        self.jobs[job.job_id] = job
        return job

    def submit_remediation_request(self, request: RemediationRequest, requested_by: str = "web") -> EndpointJob:
        self.counter += 1
        job = EndpointJob(
            job_id=f"job-{self.counter}",
            device_uid=request.target_device_uid,
            job_type=request.action,
            status="pending",
            approval_status="pending" if request.requires_approval else "not_required",
            requested_by=requested_by,
            created_at=_timestamp(),
            updated_at=_timestamp(),
            request_payload={"parameters": dict(request.parameters), "reason": request.reason},
        )
        self.jobs[job.job_id] = job
        return job

    def execute_job(self, job_id: str) -> bool:
        job = self.jobs[job_id]
        if job.approval_status == "pending":
            return False
        completed_job = replace(job, status="completed", updated_at=_timestamp())
        self.jobs[job_id] = completed_job
        self.results[job_id] = EndpointJobResult(
            job_id=job_id,
            device_uid=job.device_uid,
            success=True,
            completed_at=_timestamp(),
            output={"finding_count": 1, "findings": [{"type": "FAKE_FINDING"}]},
        )
        return True

    def approve_job(self, job_id: str, approved_by: str):
        job = self.jobs.get(job_id)
        if not job:
            return None
        approved_job = replace(
            job,
            approval_status="approved",
            approved_by=approved_by,
            updated_at=_timestamp(),
        )
        self.jobs[job_id] = approved_job
        return approved_job

    def list_jobs(self):
        return list(self.jobs.values())

    def get_job_status(self, job_id: str):
        return self.jobs.get(job_id)

    def get_job_result(self, job_id: str):
        return self.results.get(job_id)

    def resolve_endpoint_agent_target(self, profile) -> str:
        return "http://127.0.0.1:8090"

def test_web_job_routes_create_scan_and_approval_flow() -> None:
    manager = FakeActionManager()
    app = create_app(ROOT, action_manager=manager)
    client = app.test_client()

    scan = client.post(
        "/api/jobs/scan",
        json={
            "device_uid": "device:192.168.1.10",
            "ip_address": "192.168.1.10",
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "hostname": "workstation",
        },
    )
    assert scan.status_code == 202
    scan_payload = scan.get_json()
    assert scan_payload["success"] is True
    assert scan_payload["job"]["job_type"] == "scan_endpoint"
    assert scan_payload["job"]["approval_status"] == "pending"

    jobs = client.get("/api/jobs")
    assert jobs.status_code == 200
    assert len(jobs.get_json()["jobs"]) >= 1

    approved_scan = client.post(
        f"/api/jobs/{scan_payload['job']['job_id']}/approve",
        json={"approved_by": "analyst"},
    )
    assert approved_scan.status_code == 404
    pending = client.get(f"/api/jobs/{scan_payload['job']['job_id']}").get_json()
    assert pending["job"]["approval_status"] == "pending"
    assert pending["job"]["status"] == "pending"

    remediation = client.post(
        "/api/jobs/remediate",
        json={
            "device_uid": "device:192.168.1.10",
            "reason": "manual review",
            "parameters": {"pid": 42, "executable_path": "/tmp/bad.bin"},
            "requires_approval": True,
        },
    )
    assert remediation.status_code == 202
    remediation_payload = remediation.get_json()
    assert remediation_payload["success"] is True
    assert remediation_payload["job"]["approval_status"] == "pending"

    approved = client.post(
        f"/api/jobs/{remediation_payload['job']['job_id']}/approve",
        json={"approved_by": "analyst"},
    )
    assert approved.status_code == 404
    assert manager.get_job_status(remediation_payload["job"]["job_id"]).approval_status == "pending"


def test_web_job_list_hides_deprecated_router_jobs() -> None:
    manager = FakeActionManager()
    manager.jobs["legacy-router-job"] = EndpointJob(
        job_id="legacy-router-job",
        device_uid="device:aa:bb:cc:dd:ee:ff",
        job_type="router_quarantine",
        status="pending",
        approval_status="pending",
        requested_by="web",
        created_at=_timestamp(),
        updated_at=_timestamp(),
        request_payload={"mac": "aa:bb:cc:dd:ee:ff"},
    )
    manager.jobs["scan-job"] = EndpointJob(
        job_id="scan-job",
        device_uid="device:192.168.1.10",
        job_type="scan_endpoint",
        status="pending",
        approval_status="pending",
        requested_by="web",
        created_at=_timestamp(),
        updated_at=_timestamp(),
        request_payload={"ips": ["192.168.1.10"]},
    )
    app = create_app(ROOT, action_manager=manager)
    client = app.test_client()

    jobs = client.get("/api/jobs")

    assert jobs.status_code == 200
    payload = jobs.get_json()
    assert [job["job_id"] for job in payload["jobs"]] == ["scan-job"]


def test_web_remediation_requires_target_identifier() -> None:
    app = create_app(ROOT, action_manager=FakeActionManager())
    client = app.test_client()

    response = client.post(
        "/api/jobs/remediate",
        json={
            "reason": "manual review",
            "parameters": {"pid": 42, "executable_path": "/tmp/bad.bin"},
            "requires_approval": True,
        },
    )

    assert response.status_code == 400
    payload = response.get_json()
    assert payload["success"] is False


def _timestamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
