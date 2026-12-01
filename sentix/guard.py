"""Agent security: signed commands, replay protection, tamper-evident audit log.

Signer is an interface. HmacSigner works with the stdlib today; swap in an
ML-DSA signer (see pqc.py) for post-quantum signatures without touching callers.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Protocol


class Signer(Protocol):
    def sign(self, data: bytes) -> bytes: ...
    def verify(self, data: bytes, sig: bytes) -> bool: ...


class HmacSigner:
    def __init__(self, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("key must be at least 32 bytes")
        self._key = key

    def sign(self, data: bytes) -> bytes:
        return hmac.new(self._key, data, hashlib.sha256).digest()

    def verify(self, data: bytes, sig: bytes) -> bool:
        return hmac.compare_digest(self.sign(data), sig)


class RejectedCommand(Exception):
    pass


@dataclass
class Command:
    action: str
    ip: str
    nonce: str
    issued_at: float
    sig: str = ""

    def payload(self) -> bytes:
        return json.dumps(
            {"action": self.action, "ip": self.ip, "nonce": self.nonce, "issued_at": self.issued_at},
            sort_keys=True, separators=(",", ":"),
        ).encode()


def sign_command(signer: Signer, action: str, ip: str, nonce: str, now: float | None = None) -> Command:
    cmd = Command(action, ip, nonce, time.time() if now is None else now)
    cmd.sig = signer.sign(cmd.payload()).hex()
    return cmd


class CommandVerifier:
    def __init__(self, signer: Signer, max_age_s: float = 60.0, store=None) -> None:
        self.store = store  # optional StateStore: replay protection that survives restarts
        self.signer = signer
        self.max_age_s = max_age_s
        self._seen: set[str] = set()

    def verify(self, cmd: Command, now: float | None = None) -> None:
        now = time.time() if now is None else now
        try:
            sig = bytes.fromhex(cmd.sig)
        except ValueError as e:
            raise RejectedCommand("malformed signature") from e
        if not self.signer.verify(cmd.payload(), sig):
            raise RejectedCommand("bad signature")
        if abs(now - cmd.issued_at) > self.max_age_s:
            raise RejectedCommand("stale command")
        if self.store is not None:
            try:  # signature and age are already verified, so forged commands never reach the store
                fresh = self.store.consume_nonce(cmd.nonce, now)
                self._calls = getattr(self, "_calls", 0) + 1
                if self._calls % 200 == 0:
                    self.store.prune(now - 2 * self.max_age_s)
            except Exception as e:
                raise RejectedCommand("state store unavailable (failing closed)") from e
            if not fresh:
                raise RejectedCommand("replayed nonce")
            return
        if cmd.nonce in self._seen:
            raise RejectedCommand("replayed nonce")
        self._seen.add(cmd.nonce)


class AuditLog:
    """Hash-chained JSONL: editing or deleting any past line breaks verification."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._last = self._load_last()

    def _load_last(self) -> str:
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                lines = [ln for ln in f.read().splitlines() if ln.strip()]
            return json.loads(lines[-1])["hash"] if lines else "0" * 64
        except FileNotFoundError:
            return "0" * 64

    def append(self, event: dict) -> None:
        body = {"ts": time.time(), "prev": self._last, "event": event}
        h = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps({**body, "hash": h}) + "\n")
        self._last = h

    def verify(self) -> bool:
        prev = "0" * 64
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for ln in f:
                    if not ln.strip():
                        continue
                    rec = json.loads(ln)
                    h = rec.pop("hash")
                    if rec["prev"] != prev:
                        return False
                    if hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest() != h:
                        return False
                    prev = h
        except FileNotFoundError:
            return True
        return True
