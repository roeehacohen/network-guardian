"""Abstract interfaces for the threat-hunting pipeline."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Iterable

from models.entities import Alert, CVERecord, Detection, DeviceSnapshot, PacketMetadata


class AbstractPacketSource(ABC):
    """Abstract packet source."""

    @abstractmethod
    def sniff(self) -> Iterable[PacketMetadata]:
        """Yield packet metadata records."""


class AbstractVulnerabilityClient(ABC):
    """Abstract vulnerability intelligence provider."""

    @abstractmethod
    def lookup(self, software_name: str) -> list[CVERecord]:
        """Lookup CVEs relevant to one software or service."""


class AbstractAnalyzer(ABC):
    """Abstract behavior analyzer."""

    @abstractmethod
    def analyze(self, device: DeviceSnapshot) -> list[Detection]:
        """Analyze one device snapshot and return detections."""


class AbstractAlertSink(ABC):
    """Abstract alert output interface."""

    @abstractmethod
    def emit(self, alerts: list[Alert]) -> None:
        """Persist or publish alerts."""
