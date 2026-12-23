"""Offscreen Qt integration with local snapshot files and no live scans."""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from integration.openclaw_adapter import OpenClawAdapter
from utils.storage import JSONStorage

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication

from gui import app, scan_worker
from gui.main_window import MainWindow


@pytest.fixture(scope="module")
def qt_app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def adapter(tmp_path):
    manager = SimpleNamespace(
        endpoint_driver=None,
        list_jobs=lambda: [],
        resolve_endpoint_agent_target=lambda profile: None,
    )
    return OpenClawAdapter(tmp_path, action_manager=manager)


@pytest.fixture
def snapshot(tmp_path):
    storage = JSONStorage(tmp_path / "network_alerts.json")
    storage.write(
        {
            "devices": [
                {
                    "device_ip": "192.168.1.8",
                    "hostname": "desk",
                    "mac_address": "02:00:00:00:00:08",
                    "router_nodes": ["study"],
                    "connection_types": ["wireless"],
                    "ssids": ["office"],
                    "open_ports": [443],
                    "services_detected": ["https"],
                    "risk_level": "CRITICAL",
                    "cves_found": [
                        {
                            "cve_id": "fixture-1",
                            "cvss_score": 9.5,
                            "description": "Sample",
                        }
                    ],
                },
                {"device_ip": "192.168.1.9", "hostname": "tablet"},
            ],
            "generated_at": "2020-01-01T00:00:00Z",
        }
    )
    return storage


@pytest.fixture
def window(qt_app, snapshot, adapter):
    view = MainWindow(adapter.backend_adapter, adapter)
    yield view
    view.close()
    view.deleteLater()


def test_scheduled_refresh_updates_both_table_and_summary(qt_app, adapter, snapshot):
    def refresh(*args, **kwargs):
        snapshot.write({"devices": []})
        return {"devices": []}, 0, 0

    adapter.operator.scan_runner = refresh
    adapter.operator.state_storage.write({"hourly_loop": {"last_run_ts": 1}})
    view = MainWindow(adapter.backend_adapter, adapter)
    try:
        assert view.total_devices_card.value_label.text() == "0"
        assert view.device_table.rowCount() == 0
        assert view.device_details_panel.name_label.text() == "-"
    finally:
        view.close()
        view.deleteLater()


def test_selection_and_empty_refresh_clear_previous_device(window, snapshot):
    assert "stale" in window.source_label.text()
    assert window.total_devices_card.value_label.text() == "2"
    assert window.vulnerable_devices_card.value_label.text() == "1"
    assert window.critical_findings_card.value_label.text() == "1"
    assert "desk" in window.alerts_panel.list_widget.item(0).text()
    assert "desk" in window.critical_panel.list_widget.item(0).text()
    assert "No endpoint jobs" in window.jobs_panel.list_widget.item(0).text()
    table = window.device_table
    details = window.device_details_panel
    findings = window.vulnerability_panel.list_widget
    rows = {table.item(i, 1).text(): i for i in range(table.rowCount())}
    table.selectRow(rows["CRITICAL"])
    assert "SSID: office" in table.item(rows["CRITICAL"], 0).text()
    assert details.router_nodes_label.text() == "study"
    assert details.services_label.text() == "https"
    assert details.open_ports_label.text() == "443"
    assert "fixture-1" in findings.item(0).text()
    assert "9.5" in findings.item(0).text()

    table.selectRow(rows["LOW"])
    assert details.hostname_label.text() == "tablet"
    assert "No known" in findings.item(0).text()
    snapshot.write({"devices": []})
    window.load_snapshot()
    assert table.rowCount() == findings.count() == 0
    assert details.hostname_label.text() == details.exposure_text.toPlainText() == "-"
    assert window.critical_findings_card.value_label.text() == "0"


def test_malformed_status_entries_are_skipped(window, monkeypatch):
    payload = {
        "jobs": [None, {"status": "failed", "result": {"success": False}}],
        "alerts": [None, {"title": "one"}],
        "summary": {"critical_findings": ["first", None]},
    }
    monkeypatch.setattr(
        window.openclaw_adapter,
        "get_status_with_snapshot",
        lambda: (payload, window.adapter.load_snapshot()),
    )
    window.load_snapshot()
    assert window.jobs_panel.list_widget.count() == 1
    assert "Agent execution failed" in window.jobs_panel.list_widget.item(0).text()
    assert window.alerts_panel.list_widget.count() == 1
    assert window.critical_panel.list_widget.count() == 1
    payload.update(jobs=None, alerts=None, summary={"critical_findings": {}})
    window.load_snapshot()
    for panel in (window.jobs_panel, window.alerts_panel, window.critical_panel):
        assert panel.list_widget.item(0).text() == panel.empty_message


@pytest.mark.parametrize(
    ("outcome", "message"),
    [
        (None, "Captured 17 packets"),
        (PermissionError(), "privileges"),
        (OSError("offline"), "offline"),
    ],
)
def test_scan_lifecycle_restores_controls(
    window, qt_app, monkeypatch, outcome, message
):
    def scan(*args, **kwargs):
        if outcome:
            raise outcome
        return {}, 17, 2

    monkeypatch.setattr(scan_worker, "run_snapshot_scan", scan)
    window.auto_button.click()
    assert window.auto_scan_timer.isActive()
    worker = window.scan_worker
    assert not window.scan_button.isEnabled()
    window.start_scan()
    assert window.scan_worker is worker
    assert worker.wait(3000)
    qt_app.processEvents()
    assert window.scan_worker is None
    assert window.scan_button.isEnabled()
    assert message in window.statusBar().currentMessage()
    window.auto_button.click()
    assert not window.auto_scan_timer.isActive()


def test_desktop_entrypoint_can_open_and_close_offscreen(
    qt_app, monkeypatch, adapter, snapshot
):
    monkeypatch.setattr(app, "QApplication", lambda args: qt_app)
    monkeypatch.setattr(app, "create_openclaw_adapter", lambda root: adapter)
    shown = []

    def close():
        for widget in qt_app.topLevelWidgets():
            if isinstance(widget, MainWindow) and widget.isVisible():
                shown.append(widget.device_table.rowCount())
                widget.close()
        qt_app.quit()

    QTimer.singleShot(0, close)
    assert app.run() == 0
    assert shown == [2]


def test_worker_distinguishes_empty_discovery_from_permission_denial(
    qt_app, tmp_path, monkeypatch
):
    succeeded, failed = [], []

    def scan(root_dir, *, scan_timeout_seconds):
        if root_dir != tmp_path:
            raise PermissionError()
        return {"devices": []}, scan_timeout_seconds, 0

    monkeypatch.setattr(scan_worker, "run_snapshot_scan", scan)
    for root in (tmp_path, tmp_path / "denied"):
        worker = scan_worker.ScanWorker(root_dir=root, scan_timeout_seconds=7)
        worker.scan_succeeded.connect(lambda *values: succeeded.append(values))
        worker.scan_failed.connect(failed.append)
        worker.run()
    assert succeeded == [({"devices": []}, 7, 0)]
    assert len(failed) == 1
    assert "privileges" in failed[0]
