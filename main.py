#!/usr/bin/env python3
"""Advanced OOP threat-hunting entrypoint for network-guardian."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from core.alert_manager import AlertManager
from core.device_tracker import DeviceTracker
from core.packet_sniffer import PacketSniffer
from core.security_monitor_app import SecurityMonitor
from detection.behavior_analyzer import BehaviorAnalyzer
from detection.vulnerability_correlator import VulnerabilityCorrelator
from integrations.nvd_client import NVDClient
from utils.config import MonitoringConfig
from models.database import create_db_engine, init_db


def build_monitor(config: MonitoringConfig) -> SecurityMonitor:
    # Resolve DB URL consistently with ActionManager
    db_url = os.environ.get("NETWORK_GUARDIAN_DB_URL")
    if not db_url:
        db_path = Path("network_guardian.db")
        db_url = f"sqlite:///{db_path}"

    engine = create_db_engine(db_url)
    init_db(engine)

    return SecurityMonitor(
        config=config,
        packet_source=PacketSniffer(),
        device_tracker=DeviceTracker(config.internal_networks),
        analyzer=BehaviorAnalyzer(config.detection),
        vulnerability_client=NVDClient(config.nvd),
        correlator=VulnerabilityCorrelator(),
        alert_manager=AlertManager(engine),
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Advanced behavioral network threat monitor")
    parser.add_argument("--config", help="Optional path to JSON config file")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    config = MonitoringConfig.from_file(args.config) if args.config else MonitoringConfig()
    monitor = build_monitor(config)
    monitor.run_once()


if __name__ == "__main__":
    main()
