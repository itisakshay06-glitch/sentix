"""Durable, atomic security state: replay nonces, capability use counts, revocations.

SQLite in WAL mode with BEGIN IMMEDIATE, so two processes (or threads with separate connections)
can never both win the same nonce or both spend the last use of a token. If the store is
unavailable the callers FAIL CLOSED: the command or token is refused.
"""
from __future__ import annotations

import sqlite3
import time


class StateStore:
    def __init__(self, path: str, busy_timeout_s: float = 10.0) -> None:
        self.path, self.timeout = path, busy_timeout_s
        # Switching journal mode needs a moment of exclusivity and ignores the busy timeout, so set
        # WAL once here (retrying), never per connection. WAL persists in the database file.
        c = self._conn()
        try:
            for attempt in range(200):
                try:
                    c.execute("PRAGMA journal_mode=WAL")
                    c.execute("CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, ts REAL NOT NULL)")
                    c.execute("CREATE INDEX IF NOT EXISTS nonces_ts ON nonces(ts)")
                    c.execute("CREATE TABLE IF NOT EXISTS uses (cap_id TEXT PRIMARY KEY, n INTEGER NOT NULL)")
                    c.execute("CREATE TABLE IF NOT EXISTS revoked (cap_id TEXT PRIMARY KEY)")
                    break
                except sqlite3.OperationalError:
                    if attempt == 199:
                        raise
                    time.sleep(0.02)
        finally:
            c.close()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=self.timeout, isolation_level=None)  # explicit transactions
        c.execute("PRAGMA synchronous=FULL")  # a spent nonce must survive a crash
        return c

    def consume_nonce(self, nonce: str, now: float) -> bool:
        """True if this nonce was unused (and is now spent); False if it was already seen."""
        c = self._conn()
        try:
            c.execute("INSERT INTO nonces(nonce, ts) VALUES (?, ?)", (nonce, now))
            return True
        except sqlite3.IntegrityError:
            return False
        finally:
            c.close()

    def prune(self, older_than: float) -> None:
        c = self._conn()
        try:
            c.execute("DELETE FROM nonces WHERE ts < ?", (older_than,))
        finally:
            c.close()

    def use_capability(self, cap_id: str, max_uses: int) -> bool:
        """Atomically spend one use. False if the limit is already reached."""
        c = self._conn()
        try:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT n FROM uses WHERE cap_id = ?", (cap_id,)).fetchone()
            used = row[0] if row else 0
            if used >= max_uses:
                c.execute("ROLLBACK")
                return False
            c.execute("INSERT INTO uses(cap_id, n) VALUES (?, 1) "
                      "ON CONFLICT(cap_id) DO UPDATE SET n = n + 1", (cap_id,))
            c.execute("COMMIT")
            return True
        except Exception:
            try:
                c.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            c.close()

    def revoke(self, cap_id: str) -> None:
        c = self._conn()
        try:
            c.execute("INSERT OR IGNORE INTO revoked(cap_id) VALUES (?)", (cap_id,))
        finally:
            c.close()

    def is_revoked(self, cap_id: str) -> bool:
        c = self._conn()
        try:
            return c.execute("SELECT 1 FROM revoked WHERE cap_id = ?", (cap_id,)).fetchone() is not None
        finally:
            c.close()
