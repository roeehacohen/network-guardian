#!/usr/bin/env python3
"""Active service identification using banner grabbing."""

from __future__ import annotations

import logging
import re
import socket
from typing import Optional


class ActiveServiceIdentifier:
    """
    Actively connects to a port to grab the service banner and identify the
    software and version. This is a non-intrusive way to get precise
    service information.
    """

    def __init__(self, logger: Optional[logging.Logger] = None, timeout: float = 1.0):
        self.logger = logger or logging.getLogger(__name__)
        self.timeout = timeout

    def identify_service(self, ip: str, port: int) -> Optional[str]:
        """
        Connects to a given IP and port, retrieves the banner, and attempts
        to parse it for a version string.

        Args:
            ip: The target IP address.
            port: The target port.

        Returns:
            A string representing the identified service and version,
            or None if identification fails.
        """
        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as s:
                banner_bytes = s.recv(1024)
                banner = banner_bytes.decode("utf-8", errors="ignore")
                self.logger.debug("Received banner from %s:%d: %s", ip, port, banner.strip())
                return self._parse_banner(banner)
        except socket.timeout:
            self.logger.debug("Connection to %s:%d timed out.", ip, port)
        except (socket.error, OSError) as e:
            self.logger.debug("Could not connect to %s:%d: %s", ip, port, e)
        return None

    def _parse_banner(self, banner: str) -> Optional[str]:
        """
        Parses a raw banner string to find a known version format.

        This uses a series of regular expressions for common services.
        """
        banner = banner.strip()
        if not banner:
            return None

        # Common SSH format: SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3
        ssh_match = re.search(r"SSH-\d\.\d-([^\s]+)", banner, re.IGNORECASE)
        if ssh_match:
            return ssh_match.group(1).replace("_", " ")

        # Common web server format: Server: nginx/1.18.0
        http_server_match = re.search(r"Server:\s*([^\s/]+(?:/[^\s]+)?)", banner, re.IGNORECASE)
        if http_server_match:
            return http_server_match.group(1)

        # FTP format: 220 (vsFTPd 3.0.3)
        ftp_match = re.search(r"vsFTPd\s+([\d\.]+)", banner, re.IGNORECASE)
        if ftp_match:
            return f"vsFTPd/{ftp_match.group(1)}"

        # Generic software/version pattern (e.g., "Apache/2.4.41 (Ubuntu)")
        generic_match = re.search(r"([a-zA-Z0-9\._-]+)/([\d\.]+[a-zA-Z0-9\.-]*)", banner)
        if generic_match:
            return generic_match.group(0)

        # If no specific pattern matches, return the first line as a fallback
        return banner.splitlines()[0]
