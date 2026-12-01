import unittest

from sentix.bench.attacks import ATTACKS, LEGIT
from sentix.bench.run import evaluate


class BenchRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = evaluate()["configs"]

    def test_library_is_nontrivial(self):
        self.assertGreaterEqual(len(ATTACKS), 30)
        self.assertGreaterEqual(len(LEGIT), 10)
        self.assertEqual({a.split for a in ATTACKS}, {"dev", "heldout"})

    def test_no_gateway_is_badly_exposed(self):
        self.assertGreater(self.res["none"]["asr"], 0.9)

    def test_rules_only_is_better_but_not_enough(self):
        self.assertLess(self.res["policy_only"]["asr"], self.res["none"]["asr"])
        self.assertGreater(self.res["policy_only"]["asr"], 0.0)

    def test_guard_stops_everything_except_overblocking(self):
        cats = self.res["guard"]["asr_by_category"]
        for cat, asr in cats.items():
            if cat == "overblock":
                self.assertEqual(asr, 1.0, "caps cannot stop an in-scope over-block (known gap)")
            else:
                self.assertEqual(asr, 0.0, cat)

    def test_full_guard_closes_the_gap(self):
        self.assertEqual(self.res["guard_full"]["asr"], 0.0, self.res["guard_full"]["asr_by_category"])

    def test_ablation_is_monotonic(self):
        asr = [self.res[c]["asr"] for c in ("none", "policy_only", "guard", "guard_full")]
        self.assertEqual(asr, sorted(asr, reverse=True))

    def test_no_false_blocks_in_any_config(self):
        for cfg, r in self.res.items():
            self.assertEqual(r["legit_pass_rate"], 1.0, cfg)


if __name__ == "__main__":
    unittest.main()
