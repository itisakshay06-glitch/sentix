"""Drift detection and repair: make the live firewall match the desired state.

Desired state is rebuilt by replaying the tamper-evident audit log (applied blocks minus
applied unblocks), or taken from a snapshot ("last known good"). Only rules that carry the
sentix prefix are ever touched, so unrelated firewall rules are never removed.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field

from .firewall import Firewall
from .guard import AuditLog
from .policy import canonical_target, parse_target


def desired_from_audit(path: str) -> set[str]:
    audit = AuditLog(path)
    if not audit.verify():
        raise ValueError("audit log failed verification; refusing to derive desired state from it")
    state: set[str] = set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            for ln in f:
                if not ln.strip():
                    continue
                ev = json.loads(ln)["event"]
                if ev.get("result") != "applied":
                    continue
                t = parse_target(ev["ip"])  # a plain address, or the network an expiry sweep removed
                ip = str(canonical_target(t) if isinstance(t, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else t)
                if ev.get("action") == "block_ip":
                    state.add(ip)
                elif ev.get("action") == "unblock_ip":
                    state.discard(ip)
    except FileNotFoundError:
        pass
    return state


def snapshot(fw: Firewall) -> set[str]:
    """Last-known-good: the set of currently blocked IPs."""
    return set(fw.list_blocked())


@dataclass
class DriftReport:
    missing: set[str] = field(default_factory=set)      # should be blocked, is not
    unexpected: set[str] = field(default_factory=set)   # blocked, but nobody asked for it
    repaired: set[str] = field(default_factory=set)
    failed: set[str] = field(default_factory=set)

    @property
    def clean(self) -> bool:
        return not self.missing and not self.unexpected


def reconcile(fw: Firewall, desired: set[str], repair: bool = True) -> DriftReport:
    actual = set(fw.list_blocked())
    rep = DriftReport(missing=desired - actual, unexpected=actual - desired)
    if not repair:
        return rep
    for ip in sorted(rep.missing):
        try:
            fw.block(parse_target(ip))
            rep.repaired.add(ip)
        except Exception:
            rep.failed.add(ip)
    for ip in sorted(rep.unexpected):
        try:
            fw.unblock(parse_target(ip))
            rep.repaired.add(ip)
        except Exception:
            rep.failed.add(ip)
    return rep
