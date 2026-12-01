"""Health probes: "did the fix break something legitimate?"

Healer treats a change as bad if any probe fails. Probes should cover the paths you must
never lose: the management/admin path, DNS, and one or two critical services.
"""
from __future__ import annotations

import socket
from typing import Callable

Probe = Callable[[], bool]


def tcp_probe(host: str, port: int, timeout: float = 2.0) -> Probe:
    def probe() -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False
    return probe


def dns_probe(name: str) -> Probe:
    def probe() -> bool:
        try:
            socket.getaddrinfo(name, None)
            return True
        except OSError:
            return False
    return probe


def all_of(*probes: Probe) -> Probe:
    """Every probe must pass. A probe that raises counts as a failure (fail closed)."""
    def probe() -> bool:
        for p in probes:
            try:
                if not p():
                    return False
            except Exception:
                return False
        return True
    return probe
