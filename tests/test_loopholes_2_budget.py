"""Loophole 2: a flood of low-value alerts used up the whole hourly block budget, so the
real attacker's critical alert was refused."""
import os
import tempfile
import unittest

from sentix.agent import Alert, Proposal
from sentix.capability import CapabilityChecker
from sentix.firewall import InMemoryFirewall
from sentix.guard import AuditLog, CommandVerifier, HmacSigner
from sentix.healing import Healer
from sentix.orchestrator import Orchestrator
from sentix.policy import Policy


class Honest:
    def propose(self, alert):
        return Proposal("block_ip", alert.source_ip, "flagged")


def rig(budget=10):
    s = HmacSigner(b"k" * 32)
    fw = InMemoryFirewall()
    audit = AuditLog(os.path.join(tempfile.mkdtemp(), "a.jsonl"))
    pol = Policy(max_blocks_per_hour=budget)
    h = Healer(fw, pol, CommandVerifier(s), audit, capabilities=CapabilityChecker(s))
    return Orchestrator(Honest(), h, s, audit), fw


def alert(i, sev):
    return Alert(f"a{i}", f"203.0.113.{i}", "brute_force", sev, "log")


class BudgetTests(unittest.TestCase):
    def test_low_severity_flood_cannot_starve_a_critical_alert(self):
        orch, fw = rig(budget=10)
        for i in range(1, 31):                       # attacker floods 30 low-severity alerts
            orch.handle_alert(alert(i, "low"))
        self.assertEqual(orch.handle_alert(alert(200, "critical")), "applied")
        self.assertIn("203.0.113.200", fw.rules)

    def test_low_severity_is_capped_below_the_full_budget(self):
        orch, fw = rig(budget=10)
        results = [orch.handle_alert(alert(i, "low")) for i in range(1, 31)]
        self.assertLessEqual(results.count("applied"), 5)

    def test_high_severity_may_still_use_the_whole_budget(self):
        orch, fw = rig(budget=10)
        results = [orch.handle_alert(alert(i, "high")) for i in range(1, 16)]
        self.assertEqual(results.count("applied"), 10)

    def test_budget_refills_after_an_hour(self):
        pol = Policy(max_blocks_per_hour=4)
        from sentix.policy import AlertContext
        ctx = AlertContext("r", "critical")
        for i in range(4):
            pol.check("block_ip", f"203.0.113.{i + 1}", now=1000.0, ctx=ctx)
        with self.assertRaises(Exception):
            pol.check("block_ip", "203.0.113.50", now=1001.0, ctx=ctx)
        pol.check("block_ip", "203.0.113.50", now=1000.0 + 3601, ctx=ctx)

    def test_unblocks_do_not_spend_the_budget(self):
        pol = Policy(max_blocks_per_hour=1)
        for i in range(10):
            pol.check("unblock_ip", f"203.0.113.{i + 1}", now=1000.0)


if __name__ == "__main__":
    unittest.main()
