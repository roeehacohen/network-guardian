#!/usr/bin/env python3
"""Legacy-compatible backend runner for the Network Guardian monitor."""

from __future__ import annotations

import argparse
import time
import signal

from main import build_monitor
from utils.config import MonitoringConfig
from utils.logging import setup_logging, get_logger

stop_flag = False

def signal_handler(sig, frame):
    global stop_flag
    logger = get_logger("GuardianMain")
    logger.info("shutdown_signal_received", signal=sig)
    stop_flag = True

def parse_args() -> argparse.Namespace:
    """Parse backend runtime flags."""
    parser = argparse.ArgumentParser(description="Run the Network Guardian backend monitor")
    parser.add_argument("--config", help="Optional path to JSON config file")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single monitor cycle and exit",
    )
    parser.add_argument(
        "--interval-seconds",
        type=int,
        default=5,
        help="Pause between monitor cycles when running continuously",
    )
    return parser.parse_args()


def main() -> None:
    """Run the production backend monitor loop."""
    setup_logging()
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    args = parse_args()
    logger = get_logger("GuardianMain")
    config = MonitoringConfig.from_file(args.config) if args.config else MonitoringConfig()
    monitor = build_monitor(config)

    logger.info("backend_started")
    try:
        while not stop_flag:
            alerts = monitor.run_once()
            logger.info("cycle_completed", alert_count=len(alerts))
            if args.once:
                break
            if args.interval_seconds > 0:
                # Sleep in small increments to respond to stop_flag faster
                for _ in range(args.interval_seconds):
                    if stop_flag:
                        break
                    time.sleep(1)
    except Exception as exc:
        logger.error("backend_failed", error=str(exc))
        raise SystemExit(1) from exc
    finally:
        logger.info("shutdown_complete")


if __name__ == "__main__":
    main()
