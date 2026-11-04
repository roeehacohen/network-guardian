#!/usr/bin/env python3
"""
A factory and registry for dynamically loading router action drivers.
"""

from __future__ import annotations

import importlib
import logging
from typing import Any, Callable, Dict, List, Optional

# Correctly import the base class
from core.drivers.base import BaseActionDriver

# This dictionary will act as a central registry for all available router drivers.
DRIVER_REGISTRY: Dict[str, Callable[..., BaseActionDriver]] = {}
DRIVER_MODULES: Dict[str, str] = {
    "tp_link_archer_c7": "core.drivers.tplink_archer_driver",
    "xiaomi_be6500": "core.drivers.xiaomi_be6500_driver",
}


def register_driver(model_name: str) -> Callable:
    """
    A decorator that registers a router driver class in the central registry.
    This allows the system to discover drivers automatically.
    """
    def decorator(cls: Callable[..., BaseActionDriver]) -> Callable[..., BaseActionDriver]:
        logging.info("Registering router driver '%s' for model '%s'", cls.__name__, model_name)
        if model_name in DRIVER_REGISTRY:
            raise ValueError(f"Duplicate driver registration for model: {model_name}")
        DRIVER_REGISTRY[model_name] = cls
        return cls
    return decorator


def get_available_drivers() -> List[str]:
    """Returns a list of all registered router model names."""
    for model_name in DRIVER_MODULES:
        _ensure_driver_registered(model_name)
    return sorted(list(DRIVER_REGISTRY.keys()))


class RouterDriverFactory:
    """
    Creates instances of router drivers based on a model name.
    """

    @staticmethod
    def create_driver(
        model_name: str,
        config: Dict[str, Any],
        logger: logging.Logger,
    ) -> Optional[BaseActionDriver]:
        """
        Looks up a driver in the registry and creates an instance of it.
        """
        _ensure_driver_registered(model_name, logger)
        driver_class = DRIVER_REGISTRY.get(model_name)
        if not driver_class:
            logger.error("No driver found for router model: %s", model_name)
            return None

        logger.info("Creating instance of driver '%s' for model '%s'", driver_class.__name__, model_name)
        try:
            return driver_class(config=config, logger=logger)
        except Exception as e:
            logger.error("Failed to create driver instance for %s: %s", model_name, e)
            return None


def _ensure_driver_registered(model_name: str, logger: logging.Logger | None = None) -> None:
    """Import the module for one known model so its decorator can register it."""
    if model_name in DRIVER_REGISTRY:
        return

    module_name = DRIVER_MODULES.get(model_name)
    if not module_name:
        return

    try:
        module = importlib.import_module(module_name)
        if model_name not in DRIVER_REGISTRY:
            importlib.reload(module)
    except Exception as exc:
        if logger:
            logger.error("Failed to import router driver module %s for model %s: %s", module_name, model_name, exc)
