"""Firewall backends. Real backend defaults to dry-run so nothing changes by accident."""
from __future__ import annotations

import ipaddress
import subprocess
from typing import Protocol


class Firewall(Protocol):
    def block(self, ip: ipaddress._BaseAddress) -> None: ...
    def unblock(self, ip: ipaddress._BaseAddress) -> None: ...
    def is_blocked(self, ip: ipaddress._BaseAddress) -> bool: ...
    def list_blocked(self) -> set[str]: ...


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

    def list_blocked(self) -> set[str]:
        return set(self.rules)


def parse_netsh_rule_names(output: str, prefix: str) -> set[str]:
    """Extract IPs from `netsh advfirewall firewall show rule name=all` output."""
    import re
    return {m.group(1) for m in re.finditer(rf"^Rule Name:\s+{re.escape(prefix)}(\S+)\s*$", output, re.M)}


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

    def list_blocked(self) -> set[str]:
        if self.dry_run:  # derive state from the commands that WOULD have run
            state: set[str] = set()
            for a in self.log:
                name = next((x for x in a if x.startswith(f"name={self.PREFIX}")), None)
                if name is None:
                    continue
                ip = name[len(f"name={self.PREFIX}"):]
                if "add" in a:
                    state.add(ip)
                elif "delete" in a:
                    state.discard(ip)
            return state
        r = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
                           capture_output=True, text=True)
        return parse_netsh_rule_names(r.stdout, self.PREFIX)

    def is_blocked(self, ip) -> bool:
        if self.dry_run:
            return any(f"name={self.PREFIX}{ip}" in a for a in self.log if "add" in a)
        r = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule",
                            f"name={self.PREFIX}{ip}"], capture_output=True, text=True)
        return r.returncode == 0 and "No rules match" not in r.stdout
