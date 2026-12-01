"""Taint tracking: values produced by the agent are UNTRUSTED until proven equal to a
value the detector (trusted code) supplied.

The agent's output is attacker-influenced, so an authority-bearing argument such as the
target IP may only be used if it matches a trusted value exactly. `declassify_ip` is
the single place where untrusted data is allowed to become trusted, and it can only
return a value taken from the trusted set, never the agent's own string.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass


class TaintViolation(Exception):
    pass


@dataclass(frozen=True)
class Tainted:
    value: str
    source: str = "agent_output"


def declassify_ip(t: Tainted, trusted: set[str]) -> str:
    try:
        candidate = ipaddress.ip_address(t.value)
    except ValueError as e:
        raise TaintViolation(f"untrusted value is not an IP: {t.value!r}") from e
    for good in trusted:
        if ipaddress.ip_address(good) == candidate:
            return str(ipaddress.ip_address(good))  # return OUR value, not the agent's
    raise TaintViolation(f"untrusted ip {t.value!r} is not among trusted values")
