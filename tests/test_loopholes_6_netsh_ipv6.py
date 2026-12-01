"""Loophole 6: `netsh` output parsed by English label only (breaks on other Windows languages).
Loophole 7: blocking one IPv6 /128 is bypassed by moving within the /64."""
import ipaddress
import os
import tempfile
import time
import unittest

from sentix.drift import desired_from_audit, reconcile
from sentix.expiry import BlockLedger, sweep
from sentix.firewall import InMemoryFirewall, parse_netsh_rule_names
from sentix.guard import AuditLog, CommandVerifier, HmacSigner, sign_command
from sentix.healing import Healer
from sentix.policy import Policy

DASH = "----------------------------------------------------------------------"


def block_of(label, name):
    return f"{label}:                            {name}\n{DASH}\nEnabled:    Yes\n\n"


class LocaleTests(unittest.TestCase):
    def test_parses_german_french_japanese_and_english(self):
        for label in ("Regelname", "Nom de la règle", "規則名", "Rule Name"):
            out = block_of(label, "sentix-block-203.0.113.5") + block_of(label, "Core Networking")
            self.assertEqual(parse_netsh_rule_names(out, "sentix-block-"), {"203.0.113.5"}, label)

    def test_a_description_line_cannot_fake_a_rule(self):
        out = ("Rule Name:   Some Other Rule\n" + DASH + "\n"
               "Description:   sentix-block-198.51.100.7\n" + DASH + "\n")
        self.assertEqual(parse_netsh_rule_names(out, "sentix-block-"), set())

    def test_ipv6_rule_names(self):
        out = block_of("Regelname", "sentix-block-2001:db8::/64")
        self.assertEqual(parse_netsh_rule_names(out, "sentix-block-"), {"2001:db8::/64"})


def rig(protected=None, ttl=60):
    d = tempfile.mkdtemp()
    s = HmacSigner(b"k" * 32)
    fw = InMemoryFirewall()
    audit = AuditLog(os.path.join(d, "a.jsonl"))
    ledger = BlockLedger(os.path.join(d, "l.json"))
    kw = {"protected": protected} if protected else {}
    h = Healer(fw, Policy(default_block_ttl_s=ttl, **kw), CommandVerifier(s), audit, ledger=ledger)
    return s, fw, audit, ledger, h


class Ipv6Tests(unittest.TestCase):
    def test_blocking_one_v6_address_blocks_its_whole_64(self):
        s, fw, *_ , h = rig()
        self.assertEqual(h.handle(sign_command(s, "block_ip", "2001:db8:aa:1::5", "n1")), "applied")
        self.assertTrue(fw.is_blocked(ipaddress.ip_address("2001:db8:aa:1::ffff")))       # rotated within /64
        self.assertFalse(fw.is_blocked(ipaddress.ip_address("2001:db8:aa:2::5")))         # a different /64
        self.assertEqual(fw.list_blocked(), {"2001:db8:aa:1::/64"})

    def test_ipv4_stays_host_level(self):
        s, fw, *_ , h = rig()
        h.handle(sign_command(s, "block_ip", "203.0.113.5", "n1"))
        self.assertTrue(fw.is_blocked(ipaddress.ip_address("203.0.113.5")))
        self.assertFalse(fw.is_blocked(ipaddress.ip_address("203.0.113.6")))

    def test_widening_never_swallows_a_protected_address(self):
        # The /64 around 2001:db8:2::99 contains the protected gateway 2001:db8:2::1.
        s, fw, *_ , h = rig(protected=["127.0.0.0/8", "::1/128", "2001:db8:2::1/128"])
        self.assertEqual(h.handle(sign_command(s, "block_ip", "2001:db8:2::99", "n1")), "rejected")
        self.assertEqual(fw.list_blocked(), set())

    def test_drift_repair_agrees_with_what_was_applied(self):
        s, fw, audit, ledger, h = rig()
        h.handle(sign_command(s, "block_ip", "2001:db8:aa:1::5", "n1"))
        h.handle(sign_command(s, "block_ip", "203.0.113.5", "n2"))
        self.assertEqual(desired_from_audit(audit.path), fw.list_blocked())
        self.assertTrue(reconcile(fw, desired_from_audit(audit.path), repair=False).clean)

    def test_expiry_removes_the_whole_64_rule(self):
        s, fw, audit, ledger, h = rig(ttl=1)
        h.handle(sign_command(s, "block_ip", "2001:db8:aa:1::5", "n1"))
        sweep(fw, ledger, audit, now=time.time() + 100)
        self.assertEqual(fw.list_blocked(), set())
        self.assertEqual(desired_from_audit(audit.path), set())

    def test_manual_unblock_of_one_address_lifts_the_64(self):
        s, fw, audit, ledger, h = rig()
        h.handle(sign_command(s, "block_ip", "2001:db8:aa:1::5", "n1"))
        h.handle(sign_command(s, "unblock_ip", "2001:db8:aa:1::5", "n2"))
        self.assertEqual(fw.list_blocked(), set())


if __name__ == "__main__":
    unittest.main()
