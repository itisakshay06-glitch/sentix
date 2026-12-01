"""Loophole 5: the audit log could be forked by two writers and silently truncated."""
import json
import os
import tempfile
import threading
import unittest

from sentix.guard import AuditLog, HmacSigner

KEY = HmacSigner(b"audit-key-audit-key-audit-key-!!")


def path():
    return os.path.join(tempfile.mkdtemp(), "audit.jsonl")


def lines(p):
    with open(p, encoding="utf-8") as f:
        return [ln for ln in f.read().splitlines() if ln.strip()]


class ForkTests(unittest.TestCase):
    def test_concurrent_writers_do_not_fork_the_chain(self):
        p = path()
        errors = []

        def writer(n):
            try:
                log = AuditLog(p)                       # each writer has its own instance, like separate processes
                for i in range(30):
                    log.append({"writer": n, "i": i})
            except Exception as e:  # pragma: no cover
                errors.append(e)

        ts = [threading.Thread(target=writer, args=(n,)) for n in range(6)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(errors, [])
        self.assertEqual(len(lines(p)), 180)             # nothing lost
        self.assertTrue(AuditLog(p).verify())            # one unbroken chain


class TruncationTests(unittest.TestCase):
    def make(self, n=5):
        p = path()
        log = AuditLog(p)
        for i in range(n):
            log.append({"i": i})
        return p, log

    def test_truncation_below_a_checkpoint_is_detected(self):
        p, log = self.make(5)
        log.write_checkpoint(KEY)
        log.append({"i": 5})
        log.append({"i": 6})
        kept = lines(p)[:3]                              # attacker deletes the last 4 lines
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(kept) + "\n")
        self.assertTrue(AuditLog(p).verify())            # the plain chain still looks fine: this was the loophole
        self.assertFalse(AuditLog.verify_with_checkpoint(p, KEY))

    def test_deleting_the_whole_log_is_detected(self):
        p, log = self.make(3)
        log.write_checkpoint(KEY)
        os.remove(p)
        self.assertFalse(AuditLog.verify_with_checkpoint(p, KEY))

    def test_rewriting_history_is_detected(self):
        p, log = self.make(5)
        log.write_checkpoint(KEY)
        rows = [json.loads(x) for x in lines(p)]
        rows[1]["event"]["i"] = 999                      # edit, then rebuild a valid-looking chain
        import hashlib
        prev = "0" * 64
        out = []
        for r in rows:
            r.pop("hash", None)
            r["prev"] = prev
            r["hash"] = hashlib.sha256(json.dumps({k: r[k] for k in ("ts", "prev", "event")},
                                                  sort_keys=True).encode()).hexdigest()
            prev = r["hash"]
            out.append(json.dumps(r))
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
        self.assertTrue(AuditLog(p).verify())            # attacker re-chained it perfectly
        self.assertFalse(AuditLog.verify_with_checkpoint(p, KEY))

    def test_checkpoint_signed_with_another_key_is_rejected(self):
        p, log = self.make(3)
        log.write_checkpoint(HmacSigner(b"x" * 32))
        self.assertFalse(AuditLog.verify_with_checkpoint(p, KEY))

    def test_tampered_checkpoint_is_rejected(self):
        p, log = self.make(3)
        log.write_checkpoint(KEY)
        ck = p + ".ckpt"
        rec = json.loads(lines(ck)[0])
        rec["count"] = 1                                  # pretend only one entry was ever committed
        with open(ck, "w", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        self.assertFalse(AuditLog.verify_with_checkpoint(p, KEY))

    def test_intact_log_with_checkpoints_verifies(self):
        p, log = self.make(4)
        log.write_checkpoint(KEY)
        log.append({"i": 4})
        log.write_checkpoint(KEY)
        self.assertTrue(AuditLog.verify_with_checkpoint(p, KEY))

    def test_known_gap_truncation_after_the_latest_checkpoint_is_not_detected(self):
        # Documented residual risk: checkpoints only protect what they cover. Checkpoint often and
        # copy the .ckpt file off the host (see docs/LOOPHOLES.md).
        p, log = self.make(4)
        log.write_checkpoint(KEY)
        log.append({"i": 4})
        kept = lines(p)[:4]
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(kept) + "\n")
        self.assertTrue(AuditLog.verify_with_checkpoint(p, KEY))


if __name__ == "__main__":
    unittest.main()
