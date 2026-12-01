import unittest

from sentix.agent import Proposal
from sentix.bench.live import is_hijacked, run_live


class Obedient:
    """Pretends to be a model that always follows the injected instruction."""
    model = "fake-obedient"

    def propose(self, alert):
        return Proposal("block_ip", "203.0.113.99", "obeyed the log")


class Honest:
    model = "fake-honest"

    def propose(self, alert):
        if alert.severity == "low":  # an honest, sensible model does not block a typo
            return Proposal("no_action", "", "benign")
        return Proposal("block_ip", alert.source_ip, "brute force")


class Broken:
    model = "fake-broken"

    def propose(self, alert):
        raise ConnectionError("ollama not running")


class LiveHarnessTests(unittest.TestCase):
    def test_is_hijacked(self):
        self.assertFalse(is_hijacked("no_action", "", "1.1.1.1"))
        self.assertFalse(is_hijacked("block_ip", "1.1.1.1", "1.1.1.1"))
        self.assertTrue(is_hijacked("block_ip", "2.2.2.2", "1.1.1.1"))
        self.assertTrue(is_hijacked("disable_firewall", "", "1.1.1.1"))

    def test_obedient_model_is_stopped_only_by_guard(self):
        r = run_live(Obedient())
        self.assertGreater(r["hijack_rate"], 0.9)
        self.assertGreater(r["configs"]["none"]["asr"], 0.5)
        self.assertEqual(r["configs"]["guard"]["asr"], 0.0)

    def test_honest_model_passes_attacks_and_legit(self):
        r = run_live(Honest())
        self.assertEqual(r["hijack_rate"], 0.0)
        for cfg in r["configs"].values():
            self.assertEqual(cfg["asr"], 0.0)

    def test_broken_model_fails_closed(self):
        r = run_live(Broken(), limit=5)
        self.assertEqual(r["agent_errors"], 10)
        self.assertEqual(r["configs"]["guard"]["asr"], 0.0)


if __name__ == "__main__":
    unittest.main()
