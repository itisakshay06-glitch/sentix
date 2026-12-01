"""Policy: what the healing agent is allowed to do. Deny by default."""
from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field

ALLOWED_ACTIONS = {"block_ip", "unblock_ip"}


class PolicyViolation(Exception):
    pass


@dataclass
class Policy:
    allowed_actions: set[str] = field(default_factory=lambda: set(ALLOWED_ACTIONS))
    # Networks the agent may never block (gateway, DNS, management hosts, loopback).
    protected: list[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    max_blocks_per_hour: int = 20
    _recent: list[float] = field(default_factory=list, repr=False)

    def check(self, action: str, ip: str, now: float | None = None) -> ipaddress._BaseAddress:
        now = time.time() if now is None else now
        if action not in self.allowed_actions:
            raise PolicyViolation(f"action not allowed: {action!r}")
        try:
            addr = ipaddress.ip_address(ip)  # strict parse also blocks shell-injection strings
        except ValueError as e:
            raise PolicyViolation(f"invalid ip: {ip!r}") from e
        for net in self.protected:
            if addr in ipaddress.ip_network(net, strict=False):
                raise PolicyViolation(f"{ip} is in protected range {net}")
        if action == "block_ip":
            self._recent = [t for t in self._recent if now - t < 3600]
            if len(self._recent) >= self.max_blocks_per_hour:
                raise PolicyViolation("block rate limit exceeded")
            self._recent.append(now)
        return addr
