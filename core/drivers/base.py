#!/usr/bin/env python3
"""
Contains the abstract base classes for all action drivers.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List

# This import is safe because DeviceProfile is a simple data class
# with no circular dependencies.
from core.device_tracker import DeviceProfile


class BaseActionDriver(ABC):
    """
    Abstract base class for an action driver. Each driver implements the
    technical steps to perform actions on a specific type of network gear
    or endpoint.
    """

    @abstractmethod
    def trigger_scan(self, profile: DeviceProfile) -> List[Dict[str, Any]]:
        """Triggers a scan on an endpoint device."""
        raise NotImplementedError

    @abstractmethod
    def remediate_threat(self, threat_info: Dict[str, Any]) -> bool:
        """Attempts to remediate a specific threat on an endpoint."""
        raise NotImplementedError

    def list_connected_clients(self) -> List[Dict[str, Any]]:
        """Return router-connected client inventory when the driver supports it."""
        return []

    def get_inventory_diagnostics(self) -> Dict[str, Any]:
        """Return non-sensitive diagnostics for router client inventory probing."""
        return {}

    def quarantine_device(self, mac: str, reason: str) -> bool:
        """Fail closed until a driver implements and validates network isolation."""
        return False

    def release_from_quarantine(self, mac: str) -> bool:
        """Fail closed until a driver implements and validates network release."""
        return False
