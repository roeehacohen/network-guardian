"""Summary card widget."""

from __future__ import annotations

from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout


class SummaryCard(QFrame):
    """Compact dashboard metric card."""

    def __init__(self, caption: str, value: str, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("SummaryCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(6)

        self.value_label = QLabel(value)
        self.value_label.setObjectName("SummaryValue")
        caption_label = QLabel(caption)
        caption_label.setObjectName("SummaryCaption")

        layout.addWidget(self.value_label)
        layout.addWidget(caption_label)

    def set_value(self, value: str) -> None:
        self.value_label.setText(value)
