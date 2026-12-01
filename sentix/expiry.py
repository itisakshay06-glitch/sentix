"""Block expiry: every block carries a deadline, and `sweep` removes blocks that are past it.

The ledger is a small JSON file written atomically (temp file + replace), so a crash cannot leave a
half-written ledger. A failed unblock keeps the entry, so it is retried on the next sweep and a block
is never silently forgotten.
"""
from __future__ import annotations

import ipaddress
import json
import os
import tempfile
import threading
import time

from .guard import AuditLog
from .policy import parse_target


class BlockLedger:
    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._data: dict[str, float] = self._load()

    def _load(self) -> dict[str, float]:
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            return {str(k): float(v) for k, v in raw.items()}
        except (FileNotFoundError, ValueError):
            return {}

    def _save(self) -> None:
        d = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".ledger-")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self._data, f)
        os.replace(tmp, self.path)

    def add(self, ip: str, expires_at: float) -> None:
        with self._lock:
            self._data[ip] = max(expires_at, self._data.get(ip, 0.0))  # a re-block never shortens it
            self._save()

    def remove(self, ip: str) -> None:
        with self._lock:
            if self._data.pop(ip, None) is not None:
                self._save()

    def entries(self) -> dict[str, float]:
        with self._lock:
            return dict(self._data)

    def due(self, now: float) -> list[str]:
        with self._lock:
            return sorted(ip for ip, t in self._data.items() if t <= now)


def sweep(fw, ledger: BlockLedger, audit: AuditLog | None = None, now: float | None = None) -> list[str]:
    """Unblock every expired entry. Returns the IPs that were actually removed."""
    now = time.time() if now is None else now
    removed: list[str] = []
    for ip in ledger.due(now):
        try:
            fw.unblock(parse_target(ip))
        except Exception as e:  # keep the entry; try again next sweep
            if audit:
                audit.append({"result": "expire_failed", "action": "unblock_ip", "ip": ip,
                              "error": type(e).__name__})
            continue
        ledger.remove(ip)
        removed.append(ip)
        if audit:  # same shape as a normal unblock so drift replay sees it
            audit.append({"result": "applied", "action": "unblock_ip", "ip": ip, "reason": "ttl_expired"})
    return removed
