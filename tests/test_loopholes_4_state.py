"""Loophole 4: replay nonces and capability use counts lived in memory. Restarting the service
let an attacker replay a captured command or reuse a spent single-use token."""
import os
import tempfile
import threading
import unittest

from sentix.capability import CapabilityChecker, CapabilityDenied, mint
from sentix.guard import CommandVerifier, HmacSigner, RejectedCommand, sign_command
from sentix.state import StateStore

S = HmacSigner(b"k" * 32)
IP = "203.0.113.5"


def db():
    return os.path.join(tempfile.mkdtemp(), "state.db")


class PersistenceTests(unittest.TestCase):
    def test_replayed_command_is_rejected_after_restart(self):
        path = db()
        cmd = sign_command(S, "block_ip", IP, "n1")
        CommandVerifier(S, store=StateStore(path)).verify(cmd)
        restarted = CommandVerifier(S, store=StateStore(path))          # a new process, same disk
        with self.assertRaises(RejectedCommand):
            restarted.verify(cmd)

    def test_spent_single_use_token_stays_spent_after_restart(self):
        path = db()
        cap = mint(S, "block_ip", IP, "a1")
        CapabilityChecker(S, store=StateStore(path)).authorize(cap, "block_ip", IP)
        with self.assertRaises(CapabilityDenied):
            CapabilityChecker(S, store=StateStore(path)).authorize(cap, "block_ip", IP)

    def test_revocation_survives_restart(self):
        path = db()
        cap = mint(S, "block_ip", IP, "a1")
        CapabilityChecker(S, store=StateStore(path)).revoke(cap.cap_id)
        with self.assertRaises(CapabilityDenied):
            CapabilityChecker(S, store=StateStore(path)).authorize(cap, "block_ip", IP)

    def test_forged_command_does_not_pollute_the_store(self):
        path = db()
        v = CommandVerifier(S, store=StateStore(path))
        forged = sign_command(HmacSigner(b"x" * 32), "block_ip", IP, "victim-nonce")
        with self.assertRaises(RejectedCommand):
            v.verify(forged)
        v.verify(sign_command(S, "block_ip", IP, "victim-nonce"))      # the real one still works

    def test_unavailable_store_fails_closed(self):
        class Broken:
            def consume_nonce(self, *a, **k):
                raise OSError("disk gone")

        with self.assertRaises(RejectedCommand):
            CommandVerifier(S, store=Broken()).verify(sign_command(S, "block_ip", IP, "n1"))


class AtomicityTests(unittest.TestCase):
    def test_one_nonce_wins_across_threads_and_connections(self):
        path = db()
        results = []

        def worker():
            results.append(StateStore(path).consume_nonce("same", 1000.0))

        ts = [threading.Thread(target=worker) for _ in range(12)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(results.count(True), 1)

    def test_capability_use_limit_is_exact_under_contention(self):
        path = db()
        results = []

        def worker():
            results.append(StateStore(path).use_capability("cap-1", 3))

        ts = [threading.Thread(target=worker) for _ in range(15)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(results.count(True), 3)

    def test_old_nonces_are_pruned_but_recent_ones_are_not(self):
        st = StateStore(db())
        st.consume_nonce("old", 0.0)
        st.consume_nonce("new", 10_000.0)
        st.prune(older_than=5_000.0)
        self.assertTrue(st.consume_nonce("old", 10_001.0))              # pruned, so reusable (age check blocks it)
        self.assertFalse(st.consume_nonce("new", 10_002.0))


if __name__ == "__main__":
    unittest.main()
