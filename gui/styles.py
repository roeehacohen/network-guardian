"""Centralized Qt stylesheet for the dashboard."""

APP_STYLESHEET = """
QWidget {
    background-color: #f4f7fb;
    color: #1f2937;
    font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif;
    font-size: 13px;
}
QFrame#HeaderCard, QFrame#PanelCard, QFrame#SummaryCard {
    background-color: #ffffff;
    border: 1px solid #dbe4f0;
    border-radius: 14px;
}
QLabel#TitleLabel {
    font-size: 26px;
    font-weight: 700;
    color: #0f172a;
}
QLabel#SubtitleLabel {
    color: #64748b;
    font-size: 12px;
}
QLabel#SummaryValue {
    font-size: 24px;
    font-weight: 700;
    color: #111827;
}
QLabel#SummaryCaption {
    color: #64748b;
    font-size: 11px;
    text-transform: uppercase;
}
QPushButton {
    background-color: #0f4c81;
    color: white;
    border: none;
    border-radius: 10px;
    padding: 10px 16px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #0c3f6b;
}
QTableWidget {
    background: transparent;
    border: none;
    gridline-color: #e5edf5;
    selection-background-color: #dbeafe;
    selection-color: #0f172a;
}
QHeaderView::section {
    background-color: #eef4fa;
    border: none;
    border-bottom: 1px solid #dbe4f0;
    padding: 10px;
    font-weight: 600;
}
QListWidget {
    border: none;
    background: transparent;
}
QStatusBar {
    background: #ffffff;
    border-top: 1px solid #dbe4f0;
}
"""
