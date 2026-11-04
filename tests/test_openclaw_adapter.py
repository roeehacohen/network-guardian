from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openclaw_adapter import OPENCLAW_ACTIONS, OpenClawAdapter, create_openclaw_adapter  # noqa: E402
from models.entities import EndpointJob, EndpointJobResult, RemediationRequest  # noqa: E402


class FakeActionManager:
    def __init__(self) -> None:
        self.jobs: dict[str, EndpointJob] = {}
        self.results: dict[str, EndpointJobResult] = {}
        self.counter = 0
        self.endpoint_driver = object()

    def submit_endpoint_scan(self, profile, requested_by: str = "openclaw", *, requires_approval: bool = True) -> EndpointJob:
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

    def submit_remediation_request(self, request: RemediationRequest, requested_by: str = "openclaw") -> EndpointJob:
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
        del profile
        return "http://127.0.0.1:8090"

def test_openclaw_adapter_status_contract_uses_mock_snapshot(tmp_path: Path) -> None:
    test_root = _write_test_root(tmp_path / "network-guardian")
    adapter = create_openclaw_adapter(test_root, action_manager=FakeActionManager())

    payload = adapter.get_status()

    assert payload["status"] == "ok"
    assert "summary" in payload
    assert "devices" in payload
    assert "alerts" in payload
    assert "jobs" in payload
    assert "agent" in payload
    assert "capabilities" in payload
    assert "inventory" in payload
    assert "behavior_evidence" in payload
    assert "pending_approvals" in payload
    assert "operator" in payload
    assert payload["capabilities"]["openclaw_ready"] is True
    assert payload["actions"] == list(OPENCLAW_ACTIONS)


def test_openclaw_adapter_action_contract(tmp_path: Path) -> None:
    manager = FakeActionManager()
    test_root = _write_test_root(tmp_path / "network-guardian")
    adapter = OpenClawAdapter(test_root, action_manager=manager)
    adapter.operator.scan_runner = lambda root_dir, scan_timeout_seconds: ({}, 0, 0)

    scan_payload = adapter.submit_scan(
        {
            "device_uid": "device:192.168.1.10",
            "ip_address": "192.168.1.10",
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "hostname": "workstation",
        }
    )
    assert scan_payload["success"] is True
    assert scan_payload["job"]["job_type"] == "scan_endpoint"
    assert scan_payload["requires_approval"] is True
    assert scan_payload["job"]["approval_status"] == "pending"

    approved_scan = adapter.approve_job(scan_payload["job"]["job_id"], approved_by="analyst")
    assert approved_scan["success"] is True
    assert approved_scan["job"]["status"] == "completed"

    remediation_payload = adapter.submit_remediation(
        {
            "device_uid": "device:192.168.1.10",
            "reason": "manual review",
            "parameters": {"pid": 42},
            "requires_approval": True,
        }
    )
    assert remediation_payload["success"] is True
    assert remediation_payload["requires_approval"] is True
    assert remediation_payload["job"]["approval_status"] == "pending"

    approved = adapter.approve_job(remediation_payload["job"]["job_id"], approved_by="analyst")
    assert approved["success"] is True
    assert approved["job"]["status"] == "completed"

    refresh = adapter.refresh_inventory()
    assert refresh["success"] is True
    assert "inventory" in refresh
    assert "operator" in refresh
    action_names = {action["name"] for action in OPENCLAW_ACTIONS}
    assert "quarantine_device" not in action_names
    assert "release_device" not in action_names


def _timestamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_test_root(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "mock_data").mkdir(exist_ok=True)
    payload = {
        "devices": [
            {
                "device_ip": "192.168.1.10",
                "hostname": "workstation",
                "mac_address": "aa:bb:cc:dd:ee:ff",
                "manufacturer": "Apple",
                "device_type": "Laptop",
                "services_detected": ["https"],
                "open_ports": [443],
                "cves_found": [],
                "risk_level": "LOW",
                "reason": "",
                "last_seen": "2026-03-31T10:00:00Z",
                "source_list": ["router_client_list"],
            }
        ],
        "network_summary": {
            "total_devices": 1,
            "vulnerable_devices": 0,
            "critical_findings": [],
            "vulnerable_services_detected": [],
            "overall_network_risk": "LOW",
            "overall_risk_score": 25,
        },
    }
    (root / "mock_data" / "security_snapshot.json").write_text(json.dumps(payload), encoding="utf-8")
    return root
