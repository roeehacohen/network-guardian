"""Centralized structured logging using structlog."""

from __future__ import annotations

import logging
import sys
from typing import Any

try:
    import structlog
except ImportError:
    structlog = None


def setup_logging(level: str = "INFO") -> None:
    """Configure structured logging for the entire project."""
    if not structlog:
        logging.basicConfig(
            level=getattr(logging, level.upper()),
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            stream=sys.stdout,
        )
        return

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.StackInfoRenderer(),
            structlog.dev.set_exc_info,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer()
        ],
        wrapper_class=structlog.make_filtering_bound_logger(getattr(logging, level.upper())),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str) -> Any:
    """Return a structured logger for the given name."""
    if structlog:
        return structlog.get_logger(name)
    return logging.getLogger(name)
