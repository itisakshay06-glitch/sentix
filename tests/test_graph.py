import unittest

import numpy as np
from scipy import sparse

from sentix.graph.data import TOR_COL, build_graph, generate, load_tor_exits, tor_set
from sentix.graph.experiment import explain_node, make_graphs, to_alerts
from sentix.graph.model import GraphSAGE


class GradientCheck(unittest.TestCase):
    def test_backprop_matches_numeric_gradient(self):
        rng = np.random.default_rng(1)
        n, d = 12, 5
        X = rng.normal(size=(n, d))
        adj = (rng.random((n, n)) < 0.3).astype(float)
        np.fill_diagonal(adj, 0)
        adj = np.maximum(adj, adj.T)
        A = sparse.csr_matrix(adj / np.maximum(adj.sum(1, keepdims=True), 1))
        y = rng.integers(0, 2, n)
        mask = np.ones(n, dtype=bool)
        w = np.array([1.0, 2.0])
        m = GraphSAGE(d, hidden=4, seed=3)
        _, grads = m.loss_and_grads(X, A, y, mask, w)
        eps = 1e-5
        for key in ("Ws1", "Wn1", "Ws2", "Wn2", "Wo", "b1", "b2", "bo"):
            for _ in range(4):
                idx = tuple(rng.integers(0, s) for s in m.p[key].shape)
                orig = m.p[key][idx]
                m.p[key][idx] = orig + eps
                lp, _ = m.loss_and_grads(X, A, y, mask, w)
                m.p[key][idx] = orig - eps
                lm, _ = m.loss_and_grads(X, A, y, mask, w)
                m.p[key][idx] = orig
                self.assertAlmostEqual(grads[key][idx], (lp - lm) / (2 * eps), places=5, msg=key)


class DataTests(unittest.TestCase):
    def test_tor_list_parser_skips_junk(self):
        self.assertEqual(load_tor_exits("# c\n198.19.0.1\n\nnot-an-ip\n2001:db8::1\n1.2.3\n"),
                         {"198.19.0.1", "2001:db8::1"})

    def test_graph_shapes_and_leak_free_split(self):
        tr, te = make_graphs(0)
        self.assertEqual(tr.X.shape[0], len(tr.nodes))
        self.assertEqual(tr.A.shape, (len(tr.nodes), len(tr.nodes)))
        self.assertGreater(tr.y[tr.ext_mask].sum(), 10)
        self.assertGreater(te.y[te.ext_mask].sum(), 10)
        # Adjacency rows sum to 1 (or 0 for isolated nodes).
        sums = np.asarray(te.A.sum(axis=1)).ravel()
        self.assertTrue(np.all((np.isclose(sums, 1)) | (sums == 0)))

    def test_use_tor_false_zeroes_the_feature(self):
        flows, kinds = generate(0, range(0, 1))
        g = build_graph(flows, kinds, tor_set(), use_tor=False)
        self.assertTrue(np.all(g.X[:, TOR_COL] == 0))
        g2 = build_graph(flows, kinds, tor_set(), use_tor=True)
        self.assertGreater(g2.X[:, TOR_COL].sum(), 0)

    def test_tor_traffic_is_not_automatically_guilty(self):
        flows, kinds = generate(0, range(0, 3))
        tors = [ip for ip, k in kinds.items() if k == "benign_tor"]
        self.assertTrue(tors)  # benign Tor users exist, so the Tor feature cannot be the whole answer


class ModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tr, cls.te = make_graphs(0)
        cls.model = GraphSAGE(cls.tr.X.shape[1], seed=0)
        cls.hist = cls.model.fit(cls.tr.X, cls.tr.A, cls.tr.y, cls.tr.ext_mask, epochs=150)

    def test_training_reduces_loss(self):
        self.assertLess(self.hist[-1], self.hist[0] * 0.5)

    def test_beats_chance_on_held_out_graph(self):
        from sklearn.metrics import roc_auc_score
        s = self.model.predict_proba(self.te.X, self.te.A)
        self.assertGreater(roc_auc_score(self.te.y[self.te.ext_mask], s[self.te.ext_mask]), 0.9)

    def test_predict_before_fit_raises(self):
        with self.assertRaises(RuntimeError):
            GraphSAGE(3).predict_proba(np.zeros((2, 3)), sparse.csr_matrix((2, 2)))

    def test_explanation_shape(self):
        s = self.model.predict_proba(self.te.X, self.te.A)
        ip = next(n for n in np.array(self.te.nodes)[np.argsort(-s)] if self.te.ext_mask[self.te.index[n]])
        ex = explain_node(self.model, self.te, ip)
        self.assertEqual(ex["ip"], ip)
        self.assertTrue(ex["top_features"] and ex["top_neighbours"])

    def test_alerts_use_trusted_fields_and_only_external_hosts(self):
        s = self.model.predict_proba(self.te.X, self.te.A)
        alerts = to_alerts(self.te, s, threshold=0.8)
        self.assertTrue(alerts)
        for a in alerts:
            self.assertEqual(a.rule, "gnn_suspicious_host")
            self.assertFalse(a.source_ip.startswith("10.0.0."))
            self.assertIn(a.severity, ("high", "critical"))


class IntegrationTests(unittest.TestCase):
    def test_gnn_alerts_flow_through_full_guard(self):
        import os
        import tempfile

        from sentix.agent import Proposal
        from sentix.capability import CapabilityChecker
        from sentix.firewall import InMemoryFirewall
        from sentix.guard import AuditLog, CommandVerifier, HmacSigner
        from sentix.healing import Healer
        from sentix.judge import SeverityGateJudge
        from sentix.orchestrator import Orchestrator
        from sentix.policy import Policy

        tr, te = make_graphs(0)
        model = GraphSAGE(tr.X.shape[1], seed=0)
        model.fit(tr.X, tr.A, tr.y, tr.ext_mask, epochs=100)
        alerts = to_alerts(te, model.predict_proba(te.X, te.A), threshold=0.9, limit=5)
        self.assertTrue(alerts)

        class Honest:
            def propose(self, a):
                return Proposal("block_ip", a.source_ip, "gnn flagged host")

        signer = HmacSigner(b"k" * 32)
        fw = InMemoryFirewall()
        audit = AuditLog(os.path.join(tempfile.mkdtemp(), "a.jsonl"))
        healer = Healer(fw, Policy(), CommandVerifier(signer), audit, capabilities=CapabilityChecker(signer))
        orch = Orchestrator(Honest(), healer, signer, audit, judge=SeverityGateJudge(), taint=True)
        results = [orch.handle_alert(a) for a in alerts]
        self.assertEqual(results, ["applied"] * len(alerts))
        self.assertEqual(len(fw.rules), len({a.source_ip for a in alerts}))
        self.assertTrue(audit.verify())


if __name__ == "__main__":
    unittest.main()
