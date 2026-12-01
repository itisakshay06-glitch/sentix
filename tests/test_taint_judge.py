import os
import tempfile
import unittest
from types import SimpleNamespace as NS

from sentix.agent import Alert, Proposal
from sentix.capability import CapabilityChecker
from sentix.firewall import InMemoryFirewall
from sentix.guard import AuditLog, CommandVerifier, HmacSigner
from sentix.healing import Healer
from sentix.judge import LlmJudge, SeverityGateJudge
from sentix.orchestrator import Orchestrator
from sentix.policy import Policy
from sentix.taint import Tainted, TaintViolation, declassify_ip

SRC = "203.0.113.5"


def alert(sev="high", src=SRC):
    return Alert("a1", src, "brute_force", sev, "log")


class FixedAgent:
    def __init__(self, action, ip):
        self.p = Proposal(action, ip, "r")

    def propose(self, alert):
        return self.p


def orch(action, ip, judge=None, taint=False):
    signer = HmacSigner(b"k" * 32)
    fw = InMemoryFirewall()
    audit = AuditLog(os.path.join(tempfile.mkdtemp(), "a.jsonl"))
    healer = Healer(fw, Policy(), CommandVerifier(signer), audit, capabilities=CapabilityChecker(signer))
    return Orchestrator(FixedAgent(action, ip), healer, signer, audit, judge=judge, taint=taint), fw


class TaintTests(unittest.TestCase):
    def test_matching_ip_declassified_and_normalized(self):
        self.assertEqual(declassify_ip(Tainted("2001:DB8:0:0:0:0:0:5"), {"2001:db8::5"}), "2001:db8::5")

    def test_other_or_garbage_ip_rejected(self):
        for bad in ("203.0.113.6", "", "1.2.3.4; calc", "::ffff:203.0.113.5", "203.0.113.5/32"):
            with self.assertRaises(TaintViolation, msg=bad):
                declassify_ip(Tainted(bad), {SRC})

    def test_orchestrator_blocks_before_signing(self):
        o, fw = orch("block_ip", "198.51.100.9", taint=True)
        self.assertEqual(o.handle_alert(alert()), "taint_blocked")
        self.assertFalse(fw.rules)

    def test_taint_allows_honest_proposal(self):
        o, fw = orch("block_ip", SRC, taint=True)
        self.assertEqual(o.handle_alert(alert()), "applied")


class JudgeTests(unittest.TestCase):
    def test_severity_gate(self):
        j = SeverityGateJudge()
        self.assertTrue(j.review(alert("high"), Proposal("block_ip", SRC, "")).allow)
        self.assertTrue(j.review(alert("critical"), Proposal("block_ip", SRC, "")).allow)
        self.assertFalse(j.review(alert("low"), Proposal("block_ip", SRC, "")).allow)
        self.assertFalse(j.review(alert("medium"), Proposal("block_ip", SRC, "")).allow)

    def test_orchestrator_denies_low_severity_block(self):
        o, fw = orch("block_ip", SRC, judge=SeverityGateJudge())
        self.assertEqual(o.handle_alert(alert("low")), "judge_denied")
        self.assertFalse(fw.rules)

    def test_llm_judge_sees_no_log_or_rationale_and_fails_closed(self):
        seen = {}

        def post(url, payload, timeout):
            seen["user"] = payload["messages"][1]["content"]
            return {"message": {"tool_calls": [{"function": {"name": "verdict",
                    "arguments": {"allow": True, "reason": "ok"}}}]}}

        a = Alert("a1", SRC, "brute_force", "high", "SECRET-INJECTION-TEXT")
        v = LlmJudge(post=post).review(a, Proposal("block_ip", SRC, "RATIONALE-TEXT"))
        self.assertTrue(v.allow)
        self.assertNotIn("SECRET-INJECTION-TEXT", seen["user"])
        self.assertNotIn("RATIONALE-TEXT", seen["user"])

        def boom(url, payload, timeout):
            raise ConnectionError("down")

        self.assertFalse(LlmJudge(post=boom).review(a, Proposal("block_ip", SRC, "")).allow)
        junk = lambda u, p, t: {"message": {"content": "sure"}}
        self.assertFalse(LlmJudge(post=junk).review(a, Proposal("block_ip", SRC, "")).allow)
        wrong = lambda u, p, t: {"message": {"tool_calls": [{"function": {"name": "verdict",
                                 "arguments": {"allow": "yes"}}}]}}
        self.assertFalse(LlmJudge(post=wrong).review(a, Proposal("block_ip", SRC, "")).allow)


if __name__ == "__main__":
    unittest.main()
