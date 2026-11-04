"""Generic list panel for dashboard-side summaries."""

from __future__ import annotations

from PySide6.QtWidgets import QFrame, QListWidget, QListWidgetItem, QLabel, QVBoxLayout


class StatusListPanel(QFrame):
    """Reusable titled list panel with empty-state support."""

    def __init__(self, title_text: str, empty_message: str, parent=None) -> None:
        super().__init__(parent)
        self.empty_message = empty_message
        self.setObjectName("PanelCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(10)

        title = QLabel(title_text)
        title.setObjectName("TitleLabel")
        title.setStyleSheet("font-size: 18px;")
        self.list_widget = QListWidget()

        layout.addWidget(title)
        layout.addWidget(self.list_widget)

    def set_entries(self, entries: list[str]) -> None:
        """Replace the panel content with a new list of entries."""
        self.list_widget.clear()
        if not entries:
            self.list_widget.addItem(QListWidgetItem(self.empty_message))
            return
        for entry in entries:
            self.list_widget.addItem(QListWidgetItem(entry))
