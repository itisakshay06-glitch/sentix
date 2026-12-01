import unittest

import numpy as np

from sentix.graph.data import build_graph, generate, tor_set
from sentix.graph.model import GraphSAGE
from sentix.graph.robust import (calibrate, conformal_metrics, evade, pad_everyone, prediction_sets,
                                 tpr_at_fpr)


class OperatingPointTests(unittest.TestCase):
    def test_tpr_at_fpr_is_calibration_independent(self):
        rng = np.random.default_rng(0)
        mal, ben = rng.normal(2, 1, 500), rng.normal(0, 1, 2000)
        a = tpr_at_fpr(mal, ben, 0.05)
        b = tpr_at_fpr(mal * 10 + 7, ben * 10 + 7, 0.05)     # a monotone rescaling must not change it
        self.assertAlmostEqual(a, b)
        self.assertTrue(0.5 < a < 0.8)

    def test_perfectly_separated_scores(self):
        self.assertEqual(tpr_at_fpr(np.array([0.9, 0.95]), np.linspace(0, 0.5, 100), 0.05), 1.0)


class EvasionTests(unittest.TestCase):
    def test_evade_adds_k_flows_per_malicious_host_only(self):
        flows, kinds = generate(0, range(0, 1))
        mal = sum(1 for k in kinds.values() if k in {"scanner", "brute", "stealth", "c2"})
        self.assertEqual(len(evade(flows, kinds, 5, 1)) - len(flows), 5 * mal)
        self.assertEqual(evade(flows, kinds, 0, 1), flows)

    def test_evasion_styles_differ(self):
        flows, kinds = generate(0, range(0, 1))
        a = evade(flows, kinds, 4, 1, "pad443")[len(flows):]
        b = evade(flows, kinds, 4, 1, "mimic")[len(flows):]
        self.assertEqual({f[2] for f in a}, {443})
        self.assertTrue({f[2] for f in b} <= {80, 8080, 8443})

    def test_symmetric_padding_pads_benign_and_malicious_alike(self):
        flows, kinds = generate(0, range(0, 1))
        extra = pad_everyone(flows, kinds, 3)[len(flows):]
        padded = {f[0] for f in extra}
        self.assertTrue(any(kinds[i] == "benign" for i in padded))
        self.assertTrue(any(kinds[i] in {"scanner", "brute", "stealth", "c2"} for i in padded))

    def test_padding_dilutes_averages_but_not_counts(self):
        flows, kinds = generate(0, range(0, 2))
        base = build_graph(flows, kinds, tor_set(), False, count_features=True)
        pad = build_graph(evade(flows, kinds, 60, 1), kinds, tor_set(), False, count_features=True)
        scanners = [n for n in base.nodes if kinds.get(n) == "scanner"]
        self.assertTrue(scanners)
        for n in scanners[:5]:
            i, j = base.index[n], pad.index[n]
            self.assertLess(pad.X[j, 6], base.X[i, 6])            # frac_tiny is diluted
            self.assertGreaterEqual(pad.X[j, 11], base.X[i, 11])  # absolute rejected count is not


class ConformalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tor = tor_set()
        tr_f, tr_k = generate(0, range(0, 6))
        cls.g_tr = build_graph(tr_f, tr_k, tor, False)
        cls.model = GraphSAGE(cls.g_tr.X.shape[1], seed=0)
        cls.model.fit(cls.g_tr.X, cls.g_tr.A, cls.g_tr.y, cls.g_tr.ext_mask, epochs=150)
        cal_f, cal_k = generate(500, range(0, 4))
        cls.q = calibrate(cls.model, build_graph(cal_f, cal_k, tor, False))
        te_f, te_k = generate(1000, range(6, 10))
        cls.g_te = build_graph(te_f, te_k, tor, False)

    def test_prediction_sets_follow_the_quantiles(self):
        sets = prediction_sets(np.array([0.0, 1.0, 0.5]), {0: 0.2, 1: 0.2})
        self.assertEqual(sets[0], frozenset({0}))
        self.assertEqual(sets[1], frozenset({1}))
        self.assertEqual(sets[2], frozenset())           # neither class is plausible

    def test_coverage_on_clean_exchangeable_data_is_close_to_target(self):
        m = conformal_metrics(self.g_te, self.model.predict_proba(self.g_te.X, self.g_te.A), self.q)
        self.assertGreater(m["coverage_malicious"], 0.8)  # target 0.9; few hundred hosts, allow slack
        self.assertLess(m["silent_miss"], 0.15)

    def test_abstention_is_a_real_outcome(self):
        sets = prediction_sets(self.model.predict_proba(self.g_te.X, self.g_te.A), self.q)
        self.assertTrue(any(len(s) != 1 for s in sets))


if __name__ == "__main__":
    unittest.main()
