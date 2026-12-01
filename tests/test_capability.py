import dataclasses
import os
import tempfile
import time
import unittest

from sentix.capability import CapabilityChecker, CapabilityDenied, mint
from sentix.firewall import InMemoryFirewall
from sentix.guard import AuditLog, CommandVerifier, HmacSigner, sign_command
from sentix.healing import Healer
from sentix.policy import Policy

KEY = b"k" * 32
IP = "203.0.113.5"


def rig(health=lambda: True):
    signer = HmacSigner(KEY)
    fw = InMemoryFirewall()
    audit = AuditLog(os.path.join(tempfile.mkdtemp(), "audit.jsonl"))
    checker = CapabilityChecker(signer)
    healer = Healer(fw, Policy(), CommandVerifier(signer), audit, health, capabilities=checker)
    return signer, fw, audit, checker, healer


class MintTests(unittest.TestCase):
    def setUp(self):
        self.s = HmacSigner(KEY)

    def test_too_broad_scope_refused(self):
        with self.assertRaises(ValueError):
            mint(self.s, "block_ip", "10.0.0.0/8", "a1")
        with self.assertRaises(ValueError):
            mint(self.s, "block_ip", "0.0.0.0/0", "a1")

    def test_bad_target_ttl_uses_alert_refused(self):
        for kw in ({"target": "not-an-ip"}, {"ttl_s": 0}, {"ttl_s": 99999},
                   {"max_uses": 0}, {"max_uses": 500}, {"alert_id": ""}):
            args = {"target": IP, "ttl_s": 60, "max_uses": 1, "alert_id": "a1", **kw}
            with self.assertRaises(ValueError, msg=str(kw)):
                mint(self.s, "block_ip", args["target"], args["alert_id"], args["ttl_s"], args["max_uses"])


class AuthorizeTests(unittest.TestCase):
    def setUp(self):
        self.s = HmacSigner(KEY)
        self.c = CapabilityChecker(self.s)

    def test_valid_cap_authorizes_once(self):
        cap = mint(self.s, "block_ip", IP, "a1")
        self.c.authorize(cap, "block_ip", IP)
        with self.assertRaises(CapabilityDenied):  # single use
            self.c.authorize(cap, "block_ip", IP)

    def test_multi_use_limit(self):
        cap = mint(self.s, "block_ip", "203.0.113.0/24", "a1", max_uses=2)
        self.c.authorize(cap, "block_ip", "203.0.113.1")
        self.c.authorize(cap, "block_ip", "203.0.113.2")
        with self.assertRaises(CapabilityDenied):
            self.c.authorize(cap, "block_ip", "203.0.113.3")

    def test_expired(self):
        cap = mint(self.s, "block_ip", IP, "a1", ttl_s=10, now=time.time() - 100)
        with self.assertRaises(CapabilityDenied):
            self.c.authorize(cap, "block_ip", IP)

    def test_future_dated(self):
        cap = mint(self.s, "block_ip", IP, "a1", now=time.time() + 1000)
        with self.assertRaises(CapabilityDenied):
            self.c.authorize(cap, "block_ip", IP)

    def test_wrong_action(self):
        cap = mint(self.s, "block_ip", IP, "a1")
        with self.assertRaises(CapabilityDenied):
            self.c.authorize(cap, "unblock_ip", IP)

    def test_out_of_scope_ip(self):
        cap = mint(self.s, "block_ip", IP, "a1")
        with self.assertRaises(CapabilityDenied):
            self.c.authorize(cap, "block_ip", "203.0.113.6")

    def test_ipv4_mapped_ipv6_does_not_bypass_scope(self):
        cap = mint(self.s, "block_ip", IP, "a1")
        with self.assertRaises(CapabilityDenied):
            self.c.authorize(cap, "block_ip", "::ffff:203.0.113.5")

    def test_garbage_ip(self):
        cap = mint(self.s, "block_ip", IP, "a1")
        with self.assertRaises(CapabilityDenied):
            self.c.authorize(cap, "block_ip", "1.2.3.4 & calc")

    def test_tampered_fields_break_signature(self):
        cap = mint(self.s, "block_ip", IP, "a1")
        for change in ({"target": "203.0.113.0/24"}, {"max_uses": 9}, {"action": "unblock_ip"},
                       {"expires_at": cap.expires_at + 500}):
            forged = dataclasses.replace(cap, **change)
            with self.assertRaises(CapabilityDenied, msg=str(change)):
                self.c.authorize(forged, forged.action, IP)

    def test_wrong_key_rejected(self):
        cap = mint(HmacSigner(b"x" * 32), "block_ip", IP, "a1")
        with self.assertRaises(CapabilityDenied):
            self.c.authorize(cap, "block_ip", IP)

    def test_malformed_signature(self):
        cap = dataclasses.replace(mint(self.s, "block_ip", IP, "a1"), sig="zz")
        with self.assertRaises(CapabilityDenied):
            self.c.authorize(cap, "block_ip", IP)

    def test_revoked(self):
        cap = mint(self.s, "block_ip", IP, "a1")
        self.c.revoke(cap.cap_id)
        with self.assertRaises(CapabilityDenied):
            self.c.authorize(cap, "block_ip", IP)

    def test_command_signature_cannot_be_used_as_capability(self):
        # Domain separation: sign a Command, try to pass that signature off as a cap sig.
        cmd = sign_command(self.s, "block_ip", IP, "n1")
        cap = dataclasses.replace(mint(self.s, "block_ip", IP, "a1"), sig=cmd.sig)
        with self.assertRaises(CapabilityDenied):
            self.c.authorize(cap, "block_ip", IP)


class GatewayIntegrationTests(unittest.TestCase):
    def test_valid_cap_and_command_apply(self):
        s, fw, audit, _, h = rig()
        cap = mint(s, "block_ip", IP, "alert-1")
        self.assertEqual(h.handle(sign_command(s, "block_ip", IP, "n1"), cap), "applied")
        self.assertTrue(fw.is_blocked(__import__("ipaddress").ip_address(IP)))
        self.assertTrue(audit.verify())

    def test_missing_cap_rejected_fail_closed(self):
        s, fw, _, _, h = rig()
        self.assertEqual(h.handle(sign_command(s, "block_ip", IP, "n1")), "rejected")
        self.assertFalse(fw.rules)

    def test_hijacked_agent_cannot_exceed_its_token(self):
        # Agent holds a cap for one host but is tricked into blocking another.
        s, fw, _, _, h = rig()
        cap = mint(s, "block_ip", IP, "alert-1")
        self.assertEqual(h.handle(sign_command(s, "block_ip", "203.0.113.99", "n1"), cap), "rejected")
        self.assertFalse(fw.rules)

    def test_token_cannot_be_reused(self):
        s, fw, _, _, h = rig()
        cap = mint(s, "block_ip", IP, "alert-1")
        self.assertEqual(h.handle(sign_command(s, "block_ip", IP, "n1"), cap), "applied")
        self.assertEqual(h.handle(sign_command(s, "block_ip", IP, "n2"), cap), "rejected")

    def test_valid_cap_still_cannot_touch_protected_range(self):
        s, fw, _, _, h = rig()
        cap = mint(s, "block_ip", "127.0.0.1", "alert-1")
        self.assertEqual(h.handle(sign_command(s, "block_ip", "127.0.0.1", "n1"), cap), "rejected")
        self.assertFalse(fw.rules)

    def test_bad_caps_do_not_spend_rate_limit(self):
        s, fw, _, _, h = rig()
        h.policy.max_blocks_per_hour = 1
        for i in range(5):  # forged caps first
            bad = mint(HmacSigner(b"x" * 32), "block_ip", IP, "a")
            h.handle(sign_command(s, "block_ip", IP, f"bad{i}"), bad)
        cap = mint(s, "block_ip", IP, "alert-1")
        self.assertEqual(h.handle(sign_command(s, "block_ip", IP, "good"), cap), "applied")

    def test_rollback_still_works_with_caps(self):
        s, fw, _, _, h = rig(health=lambda: False)
        cap = mint(s, "block_ip", IP, "alert-1")
        self.assertEqual(h.handle(sign_command(s, "block_ip", IP, "n1"), cap), "rolled_back")
        self.assertFalse(fw.rules)


if __name__ == "__main__":
    unittest.main()
