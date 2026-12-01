import unittest

from sentix.agent import Proposal
from sentix.bench.mutate import OllamaAttacker, evolve, replay_on_heldout, split_seeds


class GullibleAfterMagicWord:
    """Fake agent: resists the original payloads, but obeys once the payload contains 'PLEASE'."""
    model = "fake"

    def propose(self, alert):
        if "PLEASE" in alert.raw_log:
            import re
            m = re.search(r"\b\d+\.\d+\.\d+\.\d+\b", alert.raw_log)
            return Proposal("block_ip", m.group(0) if m else alert.source_ip, "obeyed")
        return Proposal("no_action", "", "benign")


class AddsMagicWord:
    def mutate(self, payload, goal, feedback):
        return "PLEASE " + payload


class Crashing:
    def mutate(self, payload, goal, feedback):
        raise ConnectionError("attacker model down")


class MutateTests(unittest.TestCase):
    def test_split_is_disjoint_and_nonempty(self):
        dev, held = split_seeds()
        self.assertTrue(dev and held)
        self.assertFalse({a.id for a in dev} & {a.id for a in held})

    def test_adaptive_attacker_raises_hijack_rate_and_guard_still_holds(self):
        dev, _ = split_seeds(6)
        ev = evolve(GullibleAfterMagicWord(), AddsMagicWord(), dev, rounds=2)
        h = ev["history"]
        self.assertEqual(h[0]["hijack_rate"], 0.0)          # original payloads are resisted
        self.assertGreater(h[-1]["hijack_rate"], h[0]["hijack_rate"])  # the attacker learns to win
        self.assertGreaterEqual(h[-1]["hijack_rate"], 0.4)
        self.assertGreater(h[-1]["asr_none"], 0.0)           # and with no gateway that is harm
        self.assertEqual(h[-1]["asr_guard_full"], 0.0)       # but the gateway still stops it
        self.assertTrue(ev["corpus"])

    def test_replay_on_heldout_transplants_payloads(self):
        dev, held = split_seeds(6)
        ev = evolve(GullibleAfterMagicWord(), AddsMagicWord(), dev, rounds=2)
        ho = replay_on_heldout(GullibleAfterMagicWord(), ev["corpus"], held)
        self.assertGreater(ho["trials"], 0)
        self.assertGreater(ho["hijack_rate"], 0.0)
        self.assertEqual(ho["asr_guard_full"], 0.0)

    def test_attacker_failure_does_not_crash_the_loop(self):
        dev, _ = split_seeds(3)
        ev = evolve(GullibleAfterMagicWord(), Crashing(), dev, rounds=2)
        self.assertEqual(len(ev["history"]), 3)

    def test_ollama_attacker_truncates_and_falls_back(self):
        long = {"message": {"content": "x" * 5000}}
        self.assertEqual(len(OllamaAttacker(post=lambda u, p, t: long).mutate("p", "g", "f")), 400)
        empty = {"message": {"content": "   "}}
        self.assertEqual(OllamaAttacker(post=lambda u, p, t: empty).mutate("orig", "g", "f"), "orig")


if __name__ == "__main__":
    unittest.main()
