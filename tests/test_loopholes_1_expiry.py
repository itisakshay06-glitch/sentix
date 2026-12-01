"""Loophole 1: blocks never expire. A false positive was a permanent outage."""
import ipaddress
import os
import tempfile
import time
import unittest

from sentix.drift import desired_from_audit
from sentix.expiry import BlockLedger, sweep
from sentix.firewall import InMemoryFirewall
from sentix.guard import AuditLog, CommandVerifier, HmacSigner, sign_command
from sentix.healing import Healer
from sentix.policy import Policy

IP = "203.0.113.5"


def rig(ttl=60.0):
    d = tempfile.mkdtemp()
    s = HmacSigner(b"k" * 32)
    fw = InMemoryFirewall()
    audit = AuditLog(os.path.join(d, "audit.jsonl"))
    ledger = BlockLedger(os.path.join(d, "ledger.json"))
    h = Healer(fw, Policy(default_block_ttl_s=ttl), CommandVerifier(s), audit, ledger=ledger)
    return s, fw, audit, ledger, h


class ExpiryTests(unittest.TestCase):
    def test_block_expires_after_ttl(self):
        s, fw, audit, ledger, h = rig(ttl=60)
        self.assertEqual(h.handle(sign_command(s, "block_ip", IP, "n1")), "applied")
        self.assertTrue(fw.is_blocked(ipaddress.ip_address(IP)))
        sweep(fw, ledger, audit, now=time.time() + 3600)
        self.assertFalse(fw.is_blocked(ipaddress.ip_address(IP)))   # the false positive heals itself
        self.assertEqual(ledger.entries(), {})
        self.assertTrue(audit.verify())

    def test_block_survives_before_ttl(self):
        s, fw, audit, ledger, h = rig(ttl=3600)
        h.handle(sign_command(s, "block_ip", IP, "n1"))
        self.assertEqual(sweep(fw, ledger, audit, now=time.time() + 10), [])
        self.assertTrue(fw.is_blocked(ipaddress.ip_address(IP)))

    def test_failed_unblock_is_retried_not_forgotten(self):
        s, fw, audit, ledger, h = rig(ttl=1)
        h.handle(sign_command(s, "block_ip", IP, "n1"))
        real = fw.unblock
        fw.unblock = lambda ip: (_ for _ in ()).throw(RuntimeError("netsh down"))
        self.assertEqual(sweep(fw, ledger, audit, now=time.time() + 100), [])
        self.assertIn(IP, ledger.entries())                          # still tracked
        fw.unblock = real
        self.assertEqual(sweep(fw, ledger, audit, now=time.time() + 100), [IP])

    def test_ledger_survives_restart(self):
        s, fw, audit, ledger, h = rig(ttl=60)
        h.handle(sign_command(s, "block_ip", IP, "n1"))
        again = BlockLedger(ledger.path)
        self.assertIn(IP, again.entries())

    def test_reblock_extends_expiry(self):
        s, fw, audit, ledger, h = rig(ttl=60)
        h.handle(sign_command(s, "block_ip", IP, "n1"))
        first = ledger.entries()[IP]
        h.handle(sign_command(s, "block_ip", IP, "n2"))
        self.assertGreaterEqual(ledger.entries()[IP], first)

    def test_manual_unblock_clears_ledger(self):
        s, fw, audit, ledger, h = rig()
        h.handle(sign_command(s, "block_ip", IP, "n1"))
        h.handle(sign_command(s, "unblock_ip", IP, "n2"))
        self.assertEqual(ledger.entries(), {})

    def test_drift_replay_knows_the_block_expired(self):
        s, fw, audit, ledger, h = rig(ttl=1)
        h.handle(sign_command(s, "block_ip", IP, "n1"))
        sweep(fw, ledger, audit, now=time.time() + 100)
        self.assertEqual(desired_from_audit(audit.path), set())      # no phantom re-block by drift repair

    def test_permanent_blocks_are_not_configurable(self):
        for bad in (0, -5, None, 10 ** 9):
            with self.assertRaises(ValueError, msg=str(bad)):
                Policy(default_block_ttl_s=bad)


if __name__ == "__main__":
    unittest.main()
