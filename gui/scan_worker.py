"""Optional Qt worker around the shared headless scanning service."""

from __future__ import annotations

import logging
from pathlib import Path

from PySide6.QtCore import QThread, Signal

from integration.scan_service import DEFAULT_SCAN_TIMEOUT_SECONDS, run_snapshot_scan


class ScanWorker(QThread):
    """Run a bounded passive Wi-Fi/network scan without blocking the GUI."""

    scan_succeeded = Signal(dict, int, int)
    scan_failed = Signal(str)

    def __init__(
        self,
        *,
        root_dir: Path,
        scan_timeout_seconds: int = DEFAULT_SCAN_TIMEOUT_SECONDS,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.root_dir = root_dir
        self.scan_timeout_seconds = scan_timeout_seconds
        self.logger = logging.getLogger(__name__)

    def run(self) -> None:
        try:
            report, packet_count, discovered_count = self._run_scan()
        except PermissionError:
            self.scan_failed.emit("Packet capture requires elevated privileges. Start the GUI with sudo to run live scans.")
            return
        except Exception as exc:  # pragma: no cover - defensive GUI runtime path
            self.logger.exception("GUI scan failed")
            self.scan_failed.emit(f"Scan failed: {exc}")
            return
        self.scan_succeeded.emit(report, packet_count, discovered_count)

    def _run_scan(self) -> tuple[dict, int, int]:
        return run_snapshot_scan(self.root_dir, scan_timeout_seconds=self.scan_timeout_seconds)
