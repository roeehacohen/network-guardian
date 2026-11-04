"""GUI application bootstrap."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from gui.main_window import MainWindow
from gui.runtime import resolve_root_dir
from integration.openclaw_adapter import create_openclaw_adapter


def run() -> int:
    app = QApplication(sys.argv)
    root_dir = resolve_root_dir()
    openclaw_adapter = create_openclaw_adapter(root_dir)
    window = MainWindow(openclaw_adapter.backend_adapter, openclaw_adapter)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(run())
