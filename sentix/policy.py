"""Policy: what the healing agent is allowed to do. Deny by default."""
from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field

ALLOWED_ACTIONS = {"block_ip", "unblock_ip"}
MAX_BLOCK_TTL_S = 24 * 3600.0


IPV6_BLOCK_PREFIX = 64  # an IPv6 host can rotate freely inside its /64, so that is the unit we block


def canonical_target(addr):
    """What actually gets blocked: the address itself for IPv4, the enclosing /64 for IPv6."""
    if addr.version == 6:
        return ipaddress.ip_network(f"{addr}/{IPV6_BLOCK_PREFIX}", strict=False)
    return addr


def parse_target(text: str):
    return ipaddress.ip_network(text, strict=False) if "/" in text else ipaddress.ip_address(text)


HIGH_PRIORITY = {"high", "critical"}
SPOOFABLE_RULES = {"udp_flood", "icmp_flood", "syn_flood", "dns_amplification", "ntp_amplification",
                   "port_scan_syn"}


class PolicyViolation(Exception):
    pass


@dataclass(frozen=True)
class AlertContext:
    """Trusted facts about the alert behind a command (set by the orchestrator, never the agent)."""
    rule: str
    severity: str


@dataclass
class Policy:
    allowed_actions: set[str] = field(default_factory=lambda: set(ALLOWED_ACTIONS))
    # Networks the agent may never block (gateway, DNS, management hosts, loopback).
    protected: list[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    max_blocks_per_hour: int = 20
    # Share of the hourly budget that only high/critical alerts may use. A flood of low-severity
    # alerts therefore cannot starve a real one (budget exhaustion).
    reserved_fraction: float = 0.5
    # Rules whose source address proves nothing (UDP, ICMP, SYN-only floods can be forged). Blocking a
    # forged source blocks an innocent, so these get their own tiny budget and a short block time.
    spoofable_rules: set[str] = field(default_factory=lambda: set(SPOOFABLE_RULES))
    max_spoofable_blocks_per_hour: int = 3
    spoofable_block_ttl_s: float = 300.0
    # Every block expires. A permanent block turns one false positive into a permanent outage.
    default_block_ttl_s: float = 3600.0
    _recent: list[tuple[float, bool, bool]] = field(default_factory=list, repr=False)  # (time, high, spoofable)

    def __post_init__(self) -> None:
        if not (0.0 <= self.reserved_fraction < 1.0):
            raise ValueError("reserved_fraction must be in [0, 1)")
        ttl = self.default_block_ttl_s
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or not (0 < ttl <= MAX_BLOCK_TTL_S):
            raise ValueError(f"default_block_ttl_s must be in (0, {MAX_BLOCK_TTL_S}] seconds; blocks cannot be permanent")

    def budget_utilization(self, now: float | None = None) -> float:
        """Fraction (0..1+) of the hourly block budget currently used. Operators alert on this."""
        now = time.time() if now is None else now
        used = sum(1 for e in self._recent if now - e[0] < 3600)
        return used / max(self.max_blocks_per_hour, 1)

    def is_spoofable(self, ctx) -> bool:
        return ctx is not None and ctx.rule.strip().lower() in {r.lower() for r in self.spoofable_rules}

    def block_ttl_s(self, ctx=None) -> float:
        if self.is_spoofable(ctx):
            return min(float(self.spoofable_block_ttl_s), float(self.default_block_ttl_s))
        return float(self.default_block_ttl_s)

    def check(self, action: str, ip: str, now: float | None = None, ctx: "AlertContext | None" = None
              ) -> ipaddress._BaseAddress:
        now = time.time() if now is None else now
        if action not in self.allowed_actions:
            raise PolicyViolation(f"action not allowed: {action!r}")
        try:
            addr = ipaddress.ip_address(ip)  # strict parse also blocks shell-injection strings
        except ValueError as e:
            raise PolicyViolation(f"invalid ip: {ip!r}") from e
        target = canonical_target(addr)
        tnet = target if hasattr(target, "overlaps") else ipaddress.ip_network(addr)
        for net in self.protected:
            pnet = ipaddress.ip_network(net, strict=False)
            if addr in pnet:
                raise PolicyViolation(f"{ip} is in protected range {net}")
            # Widening an IPv6 host to its /64 must never swallow a protected address.
            if pnet.version == tnet.version and pnet.overlaps(tnet):
                raise PolicyViolation(f"blocking {target} would cover protected range {net}")
        if action == "block_ip":
            high = ctx is not None and ctx.severity.lower() in HIGH_PRIORITY
            spoof = self.is_spoofable(ctx)
            self._recent = [e for e in self._recent if now - e[0] < 3600]
            if len(self._recent) >= self.max_blocks_per_hour:
                raise PolicyViolation("block rate limit exceeded")
            if spoof and sum(1 for e in self._recent if e[2]) >= self.max_spoofable_blocks_per_hour:
                raise PolicyViolation("spoofable-source block budget exhausted (blast radius bounded)")
            if not high:
                low_cap = max(1, int(self.max_blocks_per_hour * (1.0 - self.reserved_fraction)))
                if sum(1 for e in self._recent if not e[1]) >= low_cap:
                    raise PolicyViolation("low-priority block budget exhausted (rest is reserved)")
            self._recent.append((now, high, spoof))
        return addr
