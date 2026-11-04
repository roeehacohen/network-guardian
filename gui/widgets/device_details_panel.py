"""Device details panel."""

from __future__ import annotations

from PySide6.QtWidgets import QFormLayout, QFrame, QLabel, QTextEdit, QVBoxLayout

from models.gui_models import DeviceView


class DeviceDetailsPanel(QFrame):
    """Displays selected device details."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("PanelCard")
        wrapper = QVBoxLayout(self)
        wrapper.setContentsMargins(18, 18, 18, 18)
        wrapper.setSpacing(10)

        title = QLabel("Device Details")
        title.setObjectName("TitleLabel")
        title.setStyleSheet("font-size: 18px;")
        wrapper.addWidget(title)

        self.form = QFormLayout()
        self.form.setSpacing(8)
        self.identifier_label = QLabel("-")
        self.name_label = QLabel("-")
        self.manufacturer_label = QLabel("-")
        self.type_label = QLabel("-")
        self.ip_label = QLabel("-")
        self.hostname_label = QLabel("-")
        self.mac_label = QLabel("-")
        self.router_nodes_label = QLabel("-")
        self.connection_label = QLabel("-")
        self.ssid_label = QLabel("-")
        self.services_label = QLabel("-")
        self.open_ports_label = QLabel("-")
        self.risk_label = QLabel("-")
        self.last_seen_label = QLabel("-")

        self.form.addRow("Device", self.identifier_label)
        self.form.addRow("Name", self.name_label)
        self.form.addRow("Maker", self.manufacturer_label)
        self.form.addRow("Type", self.type_label)
        self.form.addRow("IP Address", self.ip_label)
        self.form.addRow("Hostname", self.hostname_label)
        self.form.addRow("MAC Address", self.mac_label)
        self.form.addRow("Seen Via", self.router_nodes_label)
        self.form.addRow("Link Type", self.connection_label)
        self.form.addRow("SSID", self.ssid_label)
        self.form.addRow("Services", self.services_label)
        self.form.addRow("Open Ports", self.open_ports_label)
        self.form.addRow("Risk Level", self.risk_label)
        self.form.addRow("Last Seen", self.last_seen_label)
        wrapper.addLayout(self.form)

        exposure_title = QLabel("Exposure")
        exposure_title.setObjectName("SummaryCaption")
        self.exposure_text = QTextEdit()
        self.exposure_text.setReadOnly(True)
        self.exposure_text.setMinimumHeight(140)
        self.exposure_text.setStyleSheet(
            "QTextEdit { background: #f8fbff; border: 1px solid #dbe4f0; border-radius: 10px; padding: 8px; }"
        )
        hint_title = QLabel("Exposure Hint")
        hint_title.setObjectName("SummaryCaption")
        self.exposure_hint_label = QLabel("-")
        self.exposure_hint_label.setWordWrap(True)
        wrapper.addWidget(exposure_title)
        wrapper.addWidget(self.exposure_text)
        wrapper.addWidget(hint_title)
        wrapper.addWidget(self.exposure_hint_label)

    def set_device(self, device: DeviceView | None) -> None:
        if device is None:
            for label in (
                self.identifier_label,
                self.name_label,
                self.manufacturer_label,
                self.type_label,
                self.ip_label,
                self.hostname_label,
                self.mac_label,
                self.router_nodes_label,
                self.connection_label,
                self.ssid_label,
                self.services_label,
                self.open_ports_label,
                self.risk_label,
                self.last_seen_label,
            ):
                label.setText("-")
            self.exposure_text.setPlainText("-")
            self.exposure_hint_label.setText("-")
            return
        self.identifier_label.setText(device.primary_identifier or device.hostname or device.ip_address)
        self.name_label.setText(device.device_name or device.hostname)
        self.manufacturer_label.setText(device.manufacturer or "Unknown")
        self.type_label.setText(device.device_type)
        self.ip_label.setText(device.ip_address)
        self.hostname_label.setText(device.hostname)
        self.mac_label.setText(device.mac_address)
        self.router_nodes_label.setText(", ".join(device.router_nodes) or "Unknown")
        self.connection_label.setText(", ".join(device.connection_types) or "Unknown")
        self.ssid_label.setText(", ".join(device.ssids) or "Unknown")
        self.services_label.setText(", ".join(device.services) or "Unknown")
        self.open_ports_label.setText(", ".join(str(port) for port in device.open_ports) or "Unknown")
        self.risk_label.setText(device.risk_level)
        self.last_seen_label.setText(device.last_seen_display or device.last_seen)
        self.exposure_text.setPlainText(device.exposure_summary or device.reason or "No additional context available.")
        self.exposure_hint_label.setText(device.exposure_hint or "Exposure details require review.")
