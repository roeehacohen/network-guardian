"""Alert generation and persistence."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, UTC
from typing import List

from sqlmodel import Session
from core.base import AbstractAlertSink
from models.entities import Alert, CVERecord, Detection
from models.database import AlertModel


class AlertManager(AbstractAlertSink):
    """Create and persist structured threat alerts in a relational database."""

    def __init__(self, engine) -> None:
        self.engine = engine

    def build_alert(self, detection: Detection, related_cves: list[CVERecord], confidence: float) -> Alert:
        return Alert(
            type=detection.detection_type,
            severity=detection.severity,
            device=detection.device_ip,
            description=detection.description,
            related_cves=[asdict(record) for record in related_cves],
            confidence=round(confidence, 2),
            timestamp=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            evidence=detection.evidence,
        )

    def emit(self, alerts: list[Alert]) -> None:
        with Session(self.engine) as session:
            for alert in alerts:
                alert_db = AlertModel(
                    type=alert.type,
                    severity=alert.severity,
                    device=alert.device,
                    description=alert.description,
                    confidence=alert.confidence,
                    timestamp=alert.timestamp,
                    related_cves=alert.related_cves,
                    evidence=alert.evidence,
                )
                session.add(alert_db)
            session.commit()
