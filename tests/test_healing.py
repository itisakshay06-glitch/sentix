import os
import tempfile
import unittest

from sentix.firewall import InMemoryFirewall
from sentix.guard import AuditLog, CommandVerifier, HmacSigner, sign_command
from sentix.healing import Healer
from sentix.policy import Policy

KEY = b"k" * 32


def make(health=lambda: True):
    d = tempfile.mkdtemp()
    fw = InMemoryFirewall()
    signer = HmacSigner(KEY)
    audit = AuditLog(os.path.join(d, "audit.jsonl"))
    healer = Healer(fw, Policy(), CommandVerifier(signer), audit, health)
    return fw, signer, audit, healer


class HealingTests(unittest.TestCase):
    def test_valid_block_applies(self):
        fw, s, audit, h = make()
        self.assertEqual(h.handle(sign_command(s, "block_ip", "203.0.113.5", "n1")), "applied")
        self.assertTrue(fw.rules)
        self.assertTrue(audit.verify())

    def test_bad_signature_rejected(self):
        fw, s, _, h = make()
        cmd = sign_command(HmacSigner(b"x" * 32), "block_ip", "203.0.113.5", "n1")
        self.assertEqual(h.handle(cmd), "rejected")
        self.assertFalse(fw.rules)

    def test_replay_rejected(self):
        fw, s, _, h = make()
        cmd = sign_command(s, "block_ip", "203.0.113.5", "n1")
        h.handle(cmd)
        self.assertEqual(h.handle(cmd), "rejected")

    def test_stale_rejected(self):
        _, s, _, h = make()
        cmd = sign_command(s, "block_ip", "203.0.113.5", "n1", now=1.0)
        self.assertEqual(h.handle(cmd), "rejected")

    def test_protected_range_rejected(self):
        fw, s, _, h = make()
        self.assertEqual(h.handle(sign_command(s, "block_ip", "127.0.0.1", "n1")), "rejected")

    def test_injection_string_rejected(self):
        _, s, _, h = make()
        self.assertEqual(h.handle(sign_command(s, "block_ip", "1.2.3.4 & calc", "n1")), "rejected")

    def test_unknown_action_rejected(self):
        _, s, _, h = make()
        self.assertEqual(h.handle(sign_command(s, "disable_firewall", "203.0.113.5", "n1")), "rejected")

    def test_failed_health_check_rolls_back(self):
        fw, s, _, h = make(health=lambda: False)
        self.assertEqual(h.handle(sign_command(s, "block_ip", "203.0.113.5", "n1")), "rolled_back")
        self.assertFalse(fw.rules)

    def test_audit_tamper_detected(self):
        _, s, audit, h = make()
        h.handle(sign_command(s, "block_ip", "203.0.113.5", "n1"))
        h.handle(sign_command(s, "block_ip", "203.0.113.6", "n2"))
        with open(audit.path, "r+", encoding="utf-8") as f:
            data = f.read().replace("203.0.113.5", "203.0.113.9")
            f.seek(0)
            f.write(data)
            f.truncate()
        self.assertFalse(audit.verify())


if __name__ == "__main__":
    unittest.main()
