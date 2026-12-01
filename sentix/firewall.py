"""Firewall backends. Real backend defaults to dry-run so nothing changes by accident."""
from __future__ import annotations

import ipaddress
import subprocess
from typing import Protocol


class Firewall(Protocol):
    def block(self, ip: ipaddress._BaseAddress) -> None: ...
    def unblock(self, ip: ipaddress._BaseAddress) -> None: ...
    def is_blocked(self, ip: ipaddress._BaseAddress) -> bool: ...


class InMemoryFirewall:
    """For tests and demos."""

    def __init__(self) -> None:
        self.rules: set[str] = set()

    def block(self, ip) -> None:
        self.rules.add(str(ip))

    def unblock(self, ip) -> None:
        self.rules.discard(str(ip))

    def is_blocked(self, ip) -> bool:
        return str(ip) in self.rules


class WindowsFirewall:
    """Windows Defender Firewall via netsh. Needs an elevated process when dry_run=False."""

    PREFIX = "sentix-block-"

    def __init__(self, dry_run: bool = True) -> None:
        self.dry_run = dry_run
        self.log: list[list[str]] = []

    def _run(self, args: list[str]) -> int:
        self.log.append(args)
        if self.dry_run:
            return 0
        # List args, no shell: the ip was already parsed by ipaddress.
        return subprocess.run(args, capture_output=True, text=True).returncode

    def block(self, ip) -> None:
        name = f"name={self.PREFIX}{ip}"
        for direction in ("in", "out"):
            rc = self._run(["netsh", "advfirewall", "firewall", "add", "rule", name,
                            f"dir={direction}", "action=block", f"remoteip={ip}"])
            if rc != 0:
                raise RuntimeError(f"netsh add rule failed ({direction}) rc={rc}")

    def unblock(self, ip) -> None:
        self._run(["netsh", "advfirewall", "firewall", "delete", "rule",
                   f"name={self.PREFIX}{ip}"])

    def is_blocked(self, ip) -> bool:
        if self.dry_run:
            return any(f"name={self.PREFIX}{ip}" in a for a in self.log if "add" in a)
        r = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule",
                            f"name={self.PREFIX}{ip}"], capture_output=True, text=True)
        return r.returncode == 0 and "No rules match" not in r.stdout
