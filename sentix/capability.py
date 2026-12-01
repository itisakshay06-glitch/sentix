"""Capability tokens: scoped, expiring, limited-use authority.

A capability says "the holder may perform ACTION on TARGET, tied to ALERT_ID, until
EXPIRES_AT, at most MAX_USES times". It is minted by trusted code (the orchestrator
that saw the real alert) and handed to the agent. A hijacked agent can then misuse
only that one narrow token, never a general permission.

Tokens are signed with the same Signer interface as commands (HMAC today, ML-DSA
later). A domain-separation prefix stops a command signature from being replayed
as a capability signature, and the other way round.
"""
from __future__ import annotations

import ipaddress
import json
import secrets
import threading
import time
from dataclasses import dataclass, replace

from .guard import Signer

DOMAIN = b"sentix-cap-v1\n"
MAX_TTL_S = 3600.0
MAX_USES_LIMIT = 10
MAX_CLOCK_SKEW_S = 5.0
# Narrowest allowed scope. Broader networks cannot be granted by a token.
MIN_PREFIX = {4: 24, 6: 64}


class CapabilityDenied(Exception):
    pass


@dataclass(frozen=True)
class Capability:
    cap_id: str
    action: str
    target: str       # CIDR; a single host is /32 (or /128)
    alert_id: str
    issued_at: float
    expires_at: float
    max_uses: int
    sig: str = ""

    def payload(self) -> bytes:
        body = {
            "cap_id": self.cap_id, "action": self.action, "target": self.target,
            "alert_id": self.alert_id, "issued_at": self.issued_at,
            "expires_at": self.expires_at, "max_uses": self.max_uses,
        }
        return DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def mint(signer: Signer, action: str, target: str, alert_id: str,
         ttl_s: float = 600.0, max_uses: int = 1, now: float | None = None) -> Capability:
    """Create a signed capability. Raises ValueError if the request is too broad."""
    net = ipaddress.ip_network(target, strict=True)  # ValueError on garbage
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise ValueError(f"target {target} is broader than /{MIN_PREFIX[net.version]}")
    if not (0 < ttl_s <= MAX_TTL_S):
        raise ValueError(f"ttl must be in (0, {MAX_TTL_S}] seconds")
    if not (1 <= max_uses <= MAX_USES_LIMIT):
        raise ValueError(f"max_uses must be in [1, {MAX_USES_LIMIT}]")
    if not alert_id:
        raise ValueError("alert_id is required")
    now = time.time() if now is None else now
    cap = Capability(secrets.token_hex(16), action, str(net), alert_id, now, now + ttl_s, max_uses)
    return replace(cap, sig=signer.sign(cap.payload()).hex())


class CapabilityChecker:
    """Verifies capabilities and enforces use limits and revocation. Thread-safe."""

    def __init__(self, signer: Signer, store=None) -> None:
        self.signer = signer
        self.store = store  # optional StateStore: use counts and revocations that survive restarts
        self._uses: dict[str, int] = {}
        self._revoked: set[str] = set()
        self._lock = threading.Lock()

    def revoke(self, cap_id: str) -> None:
        with self._lock:
            self._revoked.add(cap_id)
        if self.store is not None:
            self.store.revoke(cap_id)

    def authorize(self, cap: Capability, action: str, ip: str, now: float | None = None) -> None:
        """Raise CapabilityDenied unless `cap` permits `action` on `ip`. Consumes one use."""
        now = time.time() if now is None else now
        try:
            sig = bytes.fromhex(cap.sig)
        except ValueError as e:
            raise CapabilityDenied("malformed signature") from e
        if not self.signer.verify(cap.payload(), sig):
            raise CapabilityDenied("bad signature")
        if cap.expires_at <= cap.issued_at or cap.expires_at - cap.issued_at > MAX_TTL_S:
            raise CapabilityDenied("invalid lifetime")
        if cap.issued_at > now + MAX_CLOCK_SKEW_S:
            raise CapabilityDenied("issued in the future")
        if now >= cap.expires_at:
            raise CapabilityDenied("expired")
        if cap.action != action:
            raise CapabilityDenied(f"capability is for {cap.action!r}, not {action!r}")
        try:
            addr = ipaddress.ip_address(ip)
            net = ipaddress.ip_network(cap.target, strict=True)
        except ValueError as e:
            raise CapabilityDenied("invalid ip or target") from e
        if addr not in net:  # also False for an IPv4/IPv6 mismatch
            raise CapabilityDenied(f"{ip} is outside capability scope {cap.target}")
        if self.store is not None:
            try:
                if cap.cap_id in self._revoked or self.store.is_revoked(cap.cap_id):
                    raise CapabilityDenied("revoked")
                if not self.store.use_capability(cap.cap_id, cap.max_uses):
                    raise CapabilityDenied("use limit reached")
            except CapabilityDenied:
                raise
            except Exception as e:  # unavailable store: refuse rather than allow unlimited reuse
                raise CapabilityDenied("state store unavailable (failing closed)") from e
            return
        with self._lock:
            if cap.cap_id in self._revoked:
                raise CapabilityDenied("revoked")
            used = self._uses.get(cap.cap_id, 0)
            if used >= cap.max_uses:
                raise CapabilityDenied("use limit reached")
            self._uses[cap.cap_id] = used + 1
