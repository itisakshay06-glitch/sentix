"""Loophole 3: response-induced DoS. An attacker floods with SPOOFED source addresses (UDP, ICMP,
SYN-only traffic carries no proof of who sent it). The detector flags the forged sources, and the
automated response then blocks innocent hosts. The damage must be bounded."""
import os
import tempfile
import unittest

from sentix.agent import Alert, Proposal
from sentix.capability import CapabilityChecker
from sentix.expiry import BlockLedger
from sentix.firewall import InMemoryFirewall
from sentix.guard import AuditLog, CommandVerifier, HmacSigner
from sentix.healing import Healer
from sentix.orchestrator import Orchestrator
from sentix.policy import Policy


class Honest:
    def propose(self, alert):
        return Proposal("block_ip", alert.source_ip, "flagged")


def rig():
    d = tempfile.mkdtemp()
    s = HmacSigner(b"k" * 32)
    fw = InMemoryFirewall()
    audit = AuditLog(os.path.join(d, "a.jsonl"))
    ledger = BlockLedger(os.path.join(d, "l.json"))
    h = Healer(fw, Policy(max_blocks_per_hour=20), CommandVerifier(s), audit,
               capabilities=CapabilityChecker(s), ledger=ledger)
    return Orchestrator(Honest(), h, s, audit), fw, ledger


def alert(i, rule, sev="critical"):
    return Alert(f"a{i}", f"198.18.0.{i}", rule, sev, "log")


class SpoofBoundTests(unittest.TestCase):
    def test_spoofed_flood_can_only_block_a_few_innocents(self):
        orch, fw, _ = rig()
        victims = 40                                   # attacker forges 40 different source addresses
        applied = sum(orch.handle_alert(alert(i, "udp_flood")) == "applied" for i in range(1, victims + 1))
        self.assertLessEqual(applied, 3)               # blast radius is bounded, not 20

    def test_spoofable_blocks_are_short_lived(self):
        import time
        orch, fw, ledger = rig()
        orch.handle_alert(alert(1, "udp_flood"))
        (expiry,) = ledger.entries().values()
        self.assertLessEqual(expiry - time.time(), 301)   # minutes, not an hour

    def test_spoofed_flood_does_not_block_response_to_a_real_tcp_attack(self):
        orch, fw, _ = rig()
        for i in range(1, 41):
            orch.handle_alert(alert(i, "udp_flood"))
        self.assertEqual(orch.handle_alert(alert(200, "brute_force")), "applied")  # needs a completed handshake

    def test_non_spoofable_rules_keep_the_normal_ttl(self):
        import time
        orch, fw, ledger = rig()
        orch.handle_alert(alert(1, "brute_force"))
        (expiry,) = ledger.entries().values()
        self.assertGreater(expiry - time.time(), 1000)

    def test_rule_names_are_matched_case_insensitively(self):
        orch, fw, _ = rig()
        applied = sum(orch.handle_alert(alert(i, "UDP_Flood")) == "applied" for i in range(1, 21))
        self.assertLessEqual(applied, 3)


if __name__ == "__main__":
    unittest.main()
