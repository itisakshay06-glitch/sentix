import unittest

from sentix.bench.dos import evaluate, one_run
from sentix.bench.stats import bootstrap_ci, wilson


class StatsTests(unittest.TestCase):
    def test_bootstrap_interval_contains_the_mean_and_shrinks_with_data(self):
        small = bootstrap_ci([0, 1, 0, 1, 1])
        big = bootstrap_ci([0, 1, 0, 1, 1] * 40)
        self.assertLessEqual(small[1], small[0])
        self.assertGreaterEqual(small[2], small[0])
        self.assertLess(big[2] - big[1], small[2] - small[1])

    def test_constant_data_has_a_degenerate_interval(self):
        self.assertEqual(bootstrap_ci([3, 3, 3]), (3.0, 3.0, 3.0))

    def test_wilson_is_sane_at_zero_and_never_exceeds_bounds(self):
        p, lo, hi = wilson(0, 35)
        self.assertEqual((p, lo), (0.0, 0.0))
        self.assertTrue(0.05 < hi < 0.15)       # 0/35 is not "zero risk"
        self.assertTrue(0.0 <= wilson(35, 35)[1] <= 1.0)


class DosExperimentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = evaluate(seeds=12)["results"]

    def test_naive_blocks_every_forged_source(self):
        for flood in (10, 50, 200, 1000):
            self.assertEqual(self.res[flood]["naive"]["innocents"][0], flood)

    def test_bounded_defense_caps_innocents_at_the_spoofable_budget(self):
        for flood in (10, 50, 200, 1000):
            self.assertLessEqual(self.res[flood]["bounded"]["innocents"][0], 3.0)

    def test_budget_alone_lets_a_flood_starve_real_attackers(self):
        self.assertLess(self.res[200]["budget"]["real_pct"][0], 0.5)

    def test_reserved_budget_alone_does_not_help_against_a_critical_flood(self):
        # Honest negative result: the flood is critical, so it can spend the reserved share too.
        self.assertLess(self.res[200]["reserve"]["real_pct"][0], 0.5)

    def test_bounded_defense_still_blocks_real_attackers(self):
        for flood in (10, 50, 200, 1000):
            self.assertEqual(self.res[flood]["bounded"]["real_pct"][0], 1.0)

    def test_outage_shrinks_by_orders_of_magnitude(self):
        naive = self.res[200]["naive"]["outage_h"][0]
        bounded = self.res[200]["bounded"]["outage_h"][0]
        self.assertGreater(naive / max(bounded, 1e-9), 100)

    def test_one_run_is_deterministic_per_seed(self):
        self.assertEqual(one_run("bounded", 50, 7), one_run("bounded", 50, 7))


if __name__ == "__main__":
    unittest.main()
