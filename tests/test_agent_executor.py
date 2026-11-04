from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.config import AgentExecutionPolicy
from agent.executor import AgentExecutor
from agent.models import AgentJobRequest


class FakeScanner:
    def scan(self) -> list[dict[str, str]]:
        return [{"type": "FAKE_FINDING"}]


def test_describe_includes_policy_and_capability_details(tmp_path: Path) -> None:
    allowed_root = tmp_path / "allowed"
    policy = AgentExecutionPolicy(
        quarantine_dir=tmp_path / "quarantine",
        allowed_file_roots=(allowed_root,),
            destructive_jobs_enabled=True,
    )
    executor = AgentExecutor(
        policy=policy,
        scanner_factory=lambda: FakeScanner(),
    )

    payload = executor.describe()
    capability_details = {item["name"]: item for item in payload["capability_details"]}

    assert "scan_endpoint" in payload["capabilities"]
    assert payload["policy"]["quarantine_dir"] == str((tmp_path / "quarantine").resolve())
    assert payload["policy"]["allowed_file_roots"] == [str(allowed_root.resolve())]
    assert capability_details["delete_file"]["destructive"] is True


def test_executor_rejects_destructive_jobs_when_policy_disables_them(tmp_path: Path) -> None:
    target = tmp_path / "bad.bin"
    target.write_text("bad", encoding="utf-8")
    executor = AgentExecutor(
        policy=AgentExecutionPolicy(
            quarantine_dir=tmp_path / "quarantine",
            destructive_jobs_enabled=False,
        )
    )

    result = executor.execute(
        AgentJobRequest(job_type="delete_file", parameters={"path": str(target)})
    )

    assert result.success is False
    assert result.error_message == "Destructive jobs are disabled by policy."
    assert target.exists()


def test_executor_rejects_file_jobs_outside_allowed_roots(tmp_path: Path) -> None:
    allowed_root = tmp_path / "allowed"
    blocked_root = tmp_path / "blocked"
    allowed_root.mkdir()
    blocked_root.mkdir()
    blocked_file = blocked_root / "sample.bin"
    blocked_file.write_text("blocked", encoding="utf-8")
    executor = AgentExecutor(
        policy=AgentExecutionPolicy(
            quarantine_dir=tmp_path / "quarantine",
            allowed_file_roots=(allowed_root,),
            destructive_jobs_enabled=True,
        )
    )

    result = executor.execute(
        AgentJobRequest(job_type="delete_file", parameters={"path": str(blocked_file)})
    )

    assert result.success is False
    assert "outside the allowed roots" in (result.error_message or "")
    assert blocked_file.exists()


def test_executor_quarantines_files_within_allowed_roots(tmp_path: Path) -> None:
    allowed_root = tmp_path / "allowed"
    allowed_root.mkdir()
    target = allowed_root / "sample.bin"
    target.write_text("bad", encoding="utf-8")
    quarantine_dir = tmp_path / "quarantine"
    executor = AgentExecutor(
        policy=AgentExecutionPolicy(
            quarantine_dir=quarantine_dir,
            allowed_file_roots=(allowed_root,),
            destructive_jobs_enabled=True,
        )
    )

    result = executor.execute(
        AgentJobRequest(job_type="quarantine_file", parameters={"path": str(target)})
    )

    assert result.success is True
    assert not target.exists()
    quarantine_path = Path(result.output["quarantine_path"])
    assert quarantine_path.exists()
    assert quarantine_path.parent == quarantine_dir.resolve()
