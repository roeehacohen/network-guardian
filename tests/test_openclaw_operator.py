from __future__ import annotations

from datetime import UTC, datetime
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from integration.openclaw_operator import (  # noqa: E402
    EVENT_APPROVAL_REQUEST,
    EVENT_NEW_DEVICE,
    HOURLY_DISCOVERY_INTERVAL_SECONDS,
    OpenClawOperator,
)
from models.entities import EndpointJob, EndpointJobResult  # noqa: E402
from gui.runtime import build_adapter  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 1_710_000_000.0) -> None:
        self.current = start

    def time(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


class FakeActionManager:
    def __init__(self) -> None:
        self.jobs: dict[str, EndpointJob] = {}
        self.results: dict[str, EndpointJobResult] = {}

    def list_jobs(self):
        return list(self.jobs.values())

    def get_job_result(self, job_id: str):
        return self.results.get(job_id)


def test_operator_deduplicates_new_device_events(tmp_path: Path) -> None:
    root = _write_test_root(
        tmp_path / "network-guardian",
        {
            "devices": [_device_payload("device:1", "192.168.1.10", "workstation")],
            "network_summary": _network_summary(1),
        },
    )
    manager = FakeActionManager()
    operator = OpenClawOperator(
        root,
        action_manager=manager,
        backend_adapter=build_adapter(root, action_manager=manager),
        now_fn=FakeClock().time,
    )

    first_status = operator.build_status(run_hourly_if_due=False)
    assert [event for event in first_status["events"] if event["event_type"] == EVENT_NEW_DEVICE] == []

    _write_live_snapshot(
        root,
        {
            "devices": [
                _device_payload("device:1", "192.168.1.10", "workstation"),
                _device_payload("device:2", "192.168.1.25", "phone"),
            ],
            "network_summary": _network_summary(2),
        },
    )

    second_status = operator.build_status(run_hourly_if_due=False)
    new_device_events = [event for event in second_status["events"] if event["event_type"] == EVENT_NEW_DEVICE]
    assert len(new_device_events) == 1
    assert new_device_events[0]["device_uid"] == "device:2"

    third_status = operator.build_status(run_hourly_if_due=False)
    assert [event for event in third_status["events"] if event["event_type"] == EVENT_NEW_DEVICE] == []


def test_operator_exposes_pending_approval_events_without_execution(tmp_path: Path) -> None:
    root = _write_test_root(
        tmp_path / "network-guardian",
        {
            "devices": [_device_payload("device:1", "192.168.1.10", "workstation")],
            "network_summary": _network_summary(1),
        },
    )
    manager = FakeActionManager()
    pending_job = EndpointJob(
        job_id="job-1",
        device_uid="device:1",
        job_type="scan_endpoint",
        status="pending",
        approval_status="pending",
        requested_by="openclaw",
        created_at=_timestamp(),
        updated_at=_timestamp(),
        request_payload={"primary_identifier": "workstation"},
    )
    manager.jobs[pending_job.job_id] = pending_job
    operator = OpenClawOperator(
        root,
        action_manager=manager,
        backend_adapter=build_adapter(root, action_manager=manager),
    )

    status = operator.build_status(run_hourly_if_due=False)

    assert len(status["pending_approvals"]) == 1
    assert status["pending_approvals"][0]["job_id"] == "job-1"
    approval_events = [event for event in status["events"] if event["event_type"] == EVENT_APPROVAL_REQUEST]
    assert len(approval_events) == 1
    assert approval_events[0]["job_id"] == "job-1"


def test_operator_hourly_loop_runs_on_schedule_and_builds_summary(tmp_path: Path) -> None:
    root = _write_test_root(
        tmp_path / "network-guardian",
        {
            "devices": [_device_payload("device:1", "192.168.1.10", "workstation")],
            "network_summary": _network_summary(1),
        },
    )
    manager = FakeActionManager()
    clock = FakeClock()
    scan_calls: list[tuple[Path, int]] = []

    def fake_scan_runner(root_dir: Path, *, scan_timeout_seconds: int):
        scan_calls.append((root_dir, scan_timeout_seconds))
        return ({"devices": []}, 42, 3)

    operator = OpenClawOperator(
        root,
        action_manager=manager,
        backend_adapter=build_adapter(root, action_manager=manager),
        scan_runner=fake_scan_runner,
        now_fn=clock.time,
    )

    first_cycle = operator.run_hourly_cycle_if_due()
    assert first_cycle["success"] is None
    assert scan_calls == []

    clock.advance(HOURLY_DISCOVERY_INTERVAL_SECONDS + 1)
    second_cycle = operator.run_hourly_cycle_if_due()
    assert second_cycle["success"] is True
    assert len(scan_calls) == 1
    assert "Hourly network check" in second_cycle["summary"]


def test_operator_separates_canonical_inventory_from_behavior_evidence(tmp_path: Path) -> None:
    payload = {
        "devices": [
            {
                **_device_payload("device:1", "192.168.1.10", "workstation"),
                "risk_level": "CRITICAL",
                "reason": "Known malicious outbound traffic",
                "source_list": ["router_client_list", "passive_observation"],
            }
        ],
        "network_summary": _network_summary(1, overall_risk="CRITICAL", score=95),
        "threat_intelligence_alerts": [
            {
                "attack_id": "THREAT_INTEL_HIT",
                "source_ip": "192.168.1.10",
                "evidence": "Matched a known malicious IP.",
            }
        ],
    }
    root = _write_test_root(tmp_path / "network-guardian", payload)
    _write_live_snapshot(root, payload)
    manager = FakeActionManager()
    operator = OpenClawOperator(
        root,
        action_manager=manager,
        backend_adapter=build_adapter(root, action_manager=manager),
    )

    status = operator.build_status(run_hourly_if_due=False)

    assert len(status["inventory"]["devices"]) == 1
    assert status["inventory"]["devices"][0]["device_uid"] == "device:1"
    assert "alerts" in status["behavior_evidence"]
    assert status["behavior_evidence"]["threat_intelligence_hits"][0]["attack_id"] == "THREAT_INTEL_HIT"
    assert status["recommendations"][0]["action"] == "submit_scan"


def _device_payload(device_uid: str, ip_address: str, name: str) -> dict[str, object]:
    return {
        "device_uid": device_uid,
        "device_ip": ip_address,
        "hostname": name,
        "device_name": name,
        "mac_address": f"aa:bb:cc:dd:ee:{int(ip_address.split('.')[-1]):02x}",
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


def _network_summary(total_devices: int, *, overall_risk: str = "LOW", score: int = 25) -> dict[str, object]:
    return {
        "total_devices": total_devices,
        "vulnerable_devices": 0,
        "critical_findings": [],
        "vulnerable_services_detected": [],
        "overall_network_risk": overall_risk,
        "overall_risk_score": score,
    }


def _write_test_root(root: Path, payload: dict[str, object]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "mock_data").mkdir(exist_ok=True)
    (root / "mock_data" / "security_snapshot.json").write_text(json.dumps(payload), encoding="utf-8")
    return root


def _write_live_snapshot(root: Path, payload: dict[str, object]) -> None:
    (root / "network_alerts.json").write_text(json.dumps(payload), encoding="utf-8")


def _timestamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
