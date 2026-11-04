from __future__ import annotations

import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.drivers.factory import DRIVER_REGISTRY, RouterDriverFactory


def test_router_driver_factory_lazy_loads_xiaomi_driver() -> None:
    DRIVER_REGISTRY.pop("xiaomi_be6500", None)

    driver = RouterDriverFactory.create_driver(
        model_name="xiaomi_be6500",
        config={"password": "secret"},
        logger=logging.getLogger("test"),
    )

    assert driver is not None
    assert driver.__class__.__name__ == "XiaomiBE6500Driver"
    assert "xiaomi_be6500" in DRIVER_REGISTRY
