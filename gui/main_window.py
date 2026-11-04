"""Main dashboard window."""

from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStatusBar,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from gui.styles import APP_STYLESHEET
from gui.widgets.device_details_panel import DeviceDetailsPanel
from gui.widgets.device_table import DeviceTable
from gui.widgets.status_list_panel import StatusListPanel
from gui.widgets.summary_card import SummaryCard
from gui.widgets.vulnerability_panel import VulnerabilityPanel
from integration.backend_adapter import BackendAdapter
from integration.openclaw_adapter import OpenClawAdapter
from integration.scan_service import DEFAULT_SCAN_TIMEOUT_SECONDS
from gui.scan_worker import ScanWorker
from models.gui_models import DeviceView


AUTO_SCAN_INTERVAL_MILLISECONDS = 60 * 60 * 1000


class MainWindow(QMainWindow):
    """Professional network security dashboard."""

    def __init__(
        self,
        adapter: BackendAdapter,
        openclaw_adapter: OpenClawAdapter,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.adapter = adapter
        self.openclaw_adapter = openclaw_adapter
        self.setWindowTitle("Network Guardian Console")
        self.resize(1360, 860)
        self.setStyleSheet(APP_STYLESHEET)
        self.scan_worker: ScanWorker | None = None
        self.auto_scan_timer = QTimer(self)
        self.auto_scan_timer.setInterval(AUTO_SCAN_INTERVAL_MILLISECONDS)
        self.auto_scan_timer.timeout.connect(self.start_scan)

        root = QWidget()
        self.setCentralWidget(root)
        outer = QVBoxLayout(root)
        outer.setContentsMargins(18, 18, 18, 18)
        outer.setSpacing(16)

        outer.addWidget(self._build_header())
        outer.addLayout(self._build_summary())
        outer.addLayout(self._build_body())

        status_bar = QStatusBar()
        self.setStatusBar(status_bar)
        self.statusBar().showMessage("Idle")

        self.load_snapshot()

    def _build_header(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("HeaderCard")
        layout = QHBoxLayout(frame)
        layout.setContentsMargins(20, 18, 20, 18)

        left = QVBoxLayout()
        title = QLabel("Network Guardian Console")
        title.setObjectName("TitleLabel")
        subtitle = QLabel("Device discovery, vulnerability visibility, and operational risk overview")
        subtitle.setObjectName("SubtitleLabel")
        self.source_label = QLabel("Source: -")
        self.source_label.setObjectName("SubtitleLabel")
        self.risk_label = QLabel("Overall Risk: -")
        self.risk_label.setObjectName("SubtitleLabel")
        self.agent_label = QLabel("Agent: -")
        self.agent_label.setObjectName("SubtitleLabel")
        left.addWidget(title)
        left.addWidget(subtitle)
        left.addWidget(self.source_label)
        left.addWidget(self.risk_label)
        left.addWidget(self.agent_label)

        controls = QHBoxLayout()
        controls.setSpacing(10)
        self.scan_button = QPushButton("Scan Wi-Fi")
        self.scan_button.clicked.connect(self.start_scan)
        self.auto_button = QPushButton("Auto Monitor: Off")
        self.auto_button.clicked.connect(self.toggle_auto_scan)
        controls.addWidget(self.scan_button)
        controls.addWidget(self.auto_button)

        layout.addLayout(left)
        layout.addStretch(1)
        layout.addLayout(controls)
        return frame

    def _build_summary(self) -> QHBoxLayout:
        layout = QHBoxLayout()
        layout.setSpacing(14)
        self.total_devices_card = SummaryCard("Total Devices", "0")
        self.vulnerable_devices_card = SummaryCard("Vulnerable Devices", "0")
        self.risk_score_card = SummaryCard("Risk Score", "0")
        self.critical_findings_card = SummaryCard("Critical Findings", "0")
        layout.addWidget(self.total_devices_card)
        layout.addWidget(self.vulnerable_devices_card)
        layout.addWidget(self.risk_score_card)
        layout.addWidget(self.critical_findings_card)
        return layout

    def _build_body(self) -> QHBoxLayout:
        layout = QHBoxLayout()
        layout.setSpacing(16)

        left = QVBoxLayout()
        self.device_table = DeviceTable()
        self.device_table.device_selected.connect(self._set_selected_device)
        left.addWidget(self.device_table)

        right = QVBoxLayout()
        self.side_tabs = QTabWidget()
        self.device_details_panel = DeviceDetailsPanel()
        self.vulnerability_panel = VulnerabilityPanel()
        self.alerts_panel = StatusListPanel("Alerts", "No active alerts were generated from the current snapshot.")
        self.jobs_panel = StatusListPanel("Endpoint Jobs", "No endpoint jobs have been created yet.")
        self.critical_panel = StatusListPanel("Critical Findings", "No critical findings in the current dataset.")
        self.side_tabs.addTab(self.device_details_panel, "Device")
        self.side_tabs.addTab(self.vulnerability_panel, "Vulnerabilities")
        self.side_tabs.addTab(self.alerts_panel, "Alerts")
        self.side_tabs.addTab(self.jobs_panel, "Jobs")
        self.side_tabs.addTab(self.critical_panel, "Critical")
        right.addWidget(self.side_tabs)

        layout.addLayout(left, 3)
        layout.addLayout(right, 2)
        return layout

    def load_snapshot(self) -> None:
        snapshot = self.adapter.load_snapshot()
        status_payload = self.openclaw_adapter.get_status()
        summary = status_payload.get("summary", {})
        agent = status_payload.get("agent", {})

        self.total_devices_card.set_value(str(summary.get("total_devices", snapshot.summary.total_devices)))
        self.vulnerable_devices_card.set_value(
            str(summary.get("vulnerable_devices", snapshot.summary.vulnerable_devices))
        )
        self.risk_score_card.set_value(str(summary.get("overall_risk_score", snapshot.summary.overall_risk_score)))
        self.critical_findings_card.set_value(str(len(summary.get("critical_findings", []))))
        freshness_note = (
            f" · Snapshot: {snapshot.captured_at_display}"
            f"{' (stale)' if snapshot.is_stale else ''}"
            if snapshot.captured_at_display != "Unknown"
            else ""
        )
        self.source_label.setText(f"Source: {status_payload.get('source_label', snapshot.source_label)}{freshness_note}")
        self.risk_label.setText(f"Overall Risk: {summary.get('overall_risk_level', snapshot.summary.overall_risk_level)}")
        self.agent_label.setText(
            "Agent: "
            f"{agent.get('target', 'Not configured')} "
            f"({agent.get('mode', 'unknown')}, token {'configured' if agent.get('token_configured') else 'missing'})"
        )
        self.device_table.set_devices(snapshot.devices)
        self.alerts_panel.set_entries(self._format_alert_entries(status_payload.get("alerts", [])))
        self.jobs_panel.set_entries(self._format_job_entries(status_payload.get("jobs", [])))
        self.critical_panel.set_entries(self._format_critical_entries(summary.get("critical_findings", [])))
        if snapshot.devices:
            self._set_selected_device(snapshot.devices[0])
        else:
            self._set_selected_device(None)
        if self.scan_worker is None:
            self.statusBar().showMessage(
                "Completed"
                if not snapshot.is_stale
                else f"Completed - snapshot is stale from {snapshot.captured_at_display}"
            )

    def _set_selected_device(self, device: DeviceView | None) -> None:
        self.device_details_panel.set_device(device)
        self.vulnerability_panel.set_device(device)

    def start_scan(self) -> None:
        if self.scan_worker is not None:
            return
        self.scan_button.setEnabled(False)
        self.statusBar().showMessage(
            f"Scanning Wi-Fi for {DEFAULT_SCAN_TIMEOUT_SECONDS} seconds and running active device discovery..."
        )
        self.scan_worker = ScanWorker(root_dir=self.adapter.alerts_path.parent, parent=self)
        self.scan_worker.scan_succeeded.connect(self._on_scan_succeeded)
        self.scan_worker.scan_failed.connect(self._on_scan_failed)
        self.scan_worker.finished.connect(self._on_scan_finished)
        self.scan_worker.start()

    def toggle_auto_scan(self) -> None:
        if self.auto_scan_timer.isActive():
            self.auto_scan_timer.stop()
            self.auto_button.setText("Auto Monitor: Off")
            self.statusBar().showMessage("Automatic Wi-Fi safety scans stopped.")
            return

        self.auto_scan_timer.start()
        self.auto_button.setText("Auto Monitor: On (1h)")
        self.statusBar().showMessage("Automatic Wi-Fi safety scans enabled every hour.")
        self.start_scan()

    def _on_scan_succeeded(self, _report: dict, packet_count: int, discovered_count: int) -> None:
        self.load_snapshot()
        self.statusBar().showMessage(
            f"Completed. Captured {packet_count} packets, actively found {discovered_count} devices, and refreshed the safety view."
        )

    def _on_scan_failed(self, message: str) -> None:
        self.statusBar().showMessage(message)

    def _on_scan_finished(self) -> None:
        self.scan_worker = None
        self.scan_button.setEnabled(True)

    @staticmethod
    def _format_alert_entries(alerts: object) -> list[str]:
        if not isinstance(alerts, list):
            return []
        entries: list[str] = []
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            entries.append(
                f"{alert.get('alert_type', 'ALERT')} - {alert.get('title', 'Unknown target')}\n"
                f"{alert.get('reason', 'No reason provided')}"
            )
        return entries

    @staticmethod
    def _format_job_entries(jobs: object) -> list[str]:
        if not isinstance(jobs, list):
            return []
        entries: list[str] = []
        for job in jobs:
            if not isinstance(job, dict):
                continue
            result = job.get("result")
            result_message = ""
            if isinstance(result, dict):
                result_message = str(
                    result.get("error_message")
                    or ("Agent execution failed" if result.get("success") is False else "")
                )
            entries.append(
                f"{job.get('job_type', 'job')} - {job.get('device_uid', 'unknown-device')}\n"
                f"Status: {job.get('status', 'unknown')} | Approval: {job.get('approval_status', 'unknown')}\n"
                f"{result_message or job.get('error_message') or 'No execution notes available.'}"
            )
        return entries

    @staticmethod
    def _format_critical_entries(findings: object) -> list[str]:
        if not isinstance(findings, list):
            return []
        return [str(finding) for finding in findings if isinstance(finding, str)]
