"""Devices table widget."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QTableWidget, QTableWidgetItem

from models.gui_models import DeviceView


class DeviceTable(QTableWidget):
    """Central device list table."""

    device_selected = Signal(object)

    def __init__(self, parent=None) -> None:
        super().__init__(0, 6, parent)
        self._devices: list[DeviceView] = []
        self.setHorizontalHeaderLabels(["Device", "Risk", "Services", "Open Ports", "Exposure", "Last Seen"])
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setSelectionMode(QAbstractItemView.SingleSelection)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.verticalHeader().setVisible(False)
        self.setWordWrap(True)
        header = self.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.itemSelectionChanged.connect(self._emit_selection)

    def set_devices(self, devices: list[DeviceView]) -> None:
        self._devices = devices
        self.setRowCount(len(devices))
        for row, device in enumerate(devices):
            provenance_line = " | ".join(
                part
                for part in (
                    f"Seen via: {', '.join(device.router_nodes)}" if device.router_nodes else "",
                    f"Link: {', '.join(device.connection_types)}" if device.connection_types else "",
                    f"SSID: {', '.join(device.ssids)}" if device.ssids else "",
                )
                if part
            )
            device_lines = [
                device.primary_identifier or device.hostname or device.ip_address,
                f"Name: {device.device_name or device.hostname or 'Unknown'} | Maker: {device.manufacturer or 'Unknown'} | Type: {device.device_type or 'Device'}",
                f"{device.ip_address} | {device.mac_address}",
            ]
            if provenance_line:
                device_lines.append(provenance_line)
            values = [
                "\n".join(device_lines),
                device.risk_level,
                ", ".join(device.services) or "Unknown",
                ", ".join(str(port) for port in device.open_ports) or "Unknown",
                "\n".join(
                    [
                        f"{len(device.vulnerabilities)} findings",
                        device.exposure_summary or "No additional exposure context available.",
                        device.exposure_hint or "Exposure details require review.",
                    ]
                ),
                device.last_seen_display or device.last_seen,
            ]
            for column, value in enumerate(values):
                self.setItem(row, column, QTableWidgetItem(value))
        if devices:
            self.selectRow(0)
        self.resizeRowsToContents()

    def _emit_selection(self) -> None:
        row = self.currentRow()
        if 0 <= row < len(self._devices):
            self.device_selected.emit(self._devices[row])
