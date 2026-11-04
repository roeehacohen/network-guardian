#!/usr/bin/env python3
"""
Scans an endpoint for Indicators of Compromise (IoCs) by inspecting
running processes and network connections.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any, Dict, List, Optional

import psutil

from integrations.threat_intel_manager import ThreatIntelManager


class EndpointScanner:
    """
    Performs a scan on the local machine to find evidence of malware by
    cross-referencing local artifacts with threat intelligence.
    """

    def __init__(
        self,
        threat_intel: ThreatIntelManager,
        logger: Optional[logging.Logger] = None,
    ):
        self.logger = logger or logging.getLogger(__name__)
        self.threat_intel = threat_intel

    def scan(self) -> List[Dict[str, Any]]:
        """
        Runs a full scan of the endpoint.

        Returns:
            A list of findings (alerts) if any IoCs are detected.
        """
        self.logger.info("Starting endpoint scan...")
        findings = []
        try:
            findings.extend(self._scan_processes())
            findings.extend(self._scan_network_connections())
        except Exception as e:
            self.logger.error("An error occurred during endpoint scan: %s", e)

        if findings:
            self.logger.warning("Endpoint scan completed with %d findings.", len(findings))
        else:
            self.logger.info("Endpoint scan completed. No IoCs found.")

        return findings

    def _scan_processes(self) -> List[Dict[str, Any]]:
        """Scans running processes for malicious file hashes."""
        process_findings = []
        self.logger.debug("Scanning running processes...")

        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                if not proc.info["exe"]:
                    continue

                file_hash = self._get_file_hash(proc.info["exe"])
                if file_hash and self.threat_intel.is_malicious_hash(file_hash):
                    finding = {
                        "type": "MALICIOUS_PROCESS_DETECTED",
                        "pid": proc.info["pid"],
                        "process_name": proc.info["name"],
                        "executable_path": proc.info["exe"],
                        "file_hash": file_hash,
                        "reason": "Process executable hash matches a known malicious signature.",
                    }
                    process_findings.append(finding)
                    self.logger.critical("Malicious process found: %s", finding)

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                # Process might have terminated, or we don't have permission.
                continue
            except Exception as e:
                self.logger.error("Error scanning process %s: %s", proc.info.get("name"), e)

        return process_findings

    def _scan_network_connections(self) -> List[Dict[str, Any]]:
        """Scans active network connections for communication with malicious IPs."""
        net_findings = []
        self.logger.debug("Scanning active network connections...")

        try:
            connections = psutil.net_connections(kind="inet")
            for conn in connections:
                if conn.status == "ESTABLISHED" and conn.raddr:
                    remote_ip = conn.raddr.ip
                    if self.threat_intel.is_malicious_ip(remote_ip):
                        finding = {
                            "type": "MALICIOUS_CONNECTION_DETECTED",
                            "pid": conn.pid,
                            "local_address": f"{conn.laddr.ip}:{conn.laddr.port}",
                            "remote_address": f"{remote_ip}:{conn.raddr.port}",
                            "reason": "Established connection to a known malicious IP.",
                        }
                        net_findings.append(finding)
                        self.logger.critical("Malicious connection found: %s", finding)
        except Exception as e:
            self.logger.error("Could not scan network connections: %s", e)

        return net_findings

    def _get_file_hash(self, file_path: str, hash_algo: str = "sha256") -> Optional[str]:
        """Calculates the hash of a given file."""
        try:
            h = hashlib.new(hash_algo)
            with open(file_path, "rb") as f:
                while chunk := f.read(8192):
                    h.update(chunk)
            return h.hexdigest()
        except (FileNotFoundError, PermissionError):
            # File may be protected or have disappeared.
            return None
        except Exception as e:
            self.logger.error("Could not hash file %s: %s", file_path, e)
            return None
