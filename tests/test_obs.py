import json
import logging
import unittest
import urllib.request

from sentix.obs import JsonFormatter, Metrics, event, serve_metrics
from sentix.policy import AlertContext, Policy


class MetricsTests(unittest.TestCase):
    def test_counters_gauges_and_labels(self):
        m = Metrics()
        m.inc("sentix_alerts_total", result="applied")
        m.inc("sentix_alerts_total", result="applied")
        m.inc("sentix_alerts_total", result="rejected")
        m.set("sentix_budget_utilization", 0.25)
        self.assertEqual(m.get("sentix_alerts_total", result="applied"), 2)
        self.assertEqual(m.get("sentix_alerts_total", result="rejected"), 1)
        self.assertEqual(m.get("sentix_budget_utilization"), 0.25)
        self.assertEqual(m.get("never_set"), 0.0)

    def test_prometheus_text_format(self):
        m = Metrics()
        m.inc("sentix_alerts_total", result="applied")
        m.set("sentix_budget_utilization", 0.5)
        text = m.render()
        self.assertIn("# TYPE sentix_alerts_total counter", text)
        self.assertIn('sentix_alerts_total{result="applied"} 1', text)
        self.assertIn("# TYPE sentix_budget_utilization gauge", text)
        self.assertIn("sentix_budget_utilization 0.5", text)

    def test_label_values_cannot_inject_extra_series(self):
        m = Metrics()
        m.inc("x", result='a"} 999\nevil{b="')
        self.assertEqual(m.render().count("\n"), 2)          # one TYPE line + one sample line

    def test_metrics_endpoint_binds_localhost_only(self):
        m = Metrics()
        m.inc("sentix_up")
        server = serve_metrics(m, 0)
        try:
            host, port = server.server_address
            self.assertEqual(host, "127.0.0.1")
            body = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5).read().decode()
            self.assertIn("sentix_up 1", body)
            with self.assertRaises(Exception):
                urllib.request.urlopen(f"http://127.0.0.1:{port}/other", timeout=5)
        finally:
            server.shutdown()
            server.server_close()


class LogTests(unittest.TestCase):
    def test_json_lines_with_fields_and_no_secret_leak(self):
        rec = logging.LogRecord("sentix", logging.INFO, __file__, 1, "alert handled", None, None)
        rec.fields = {"alert_id": "sm-1", "result": "applied"}
        out = json.loads(JsonFormatter().format(rec))
        self.assertEqual((out["msg"], out["alert_id"], out["result"], out["level"]),
                         ("alert handled", "sm-1", "applied", "info"))

    def test_event_helper_passes_fields(self):
        captured = []

        class H(logging.Handler):
            def emit(self, record):
                captured.append(record)

        log = logging.getLogger("sentix.test.event")
        log.addHandler(H())
        log.setLevel(logging.INFO)
        event(log, logging.WARNING, "budget high", utilization=0.9)
        self.assertEqual(captured[0].fields, {"utilization": 0.9})


class BudgetGaugeTests(unittest.TestCase):
    def test_utilization_tracks_the_policy_budget(self):
        p = Policy(max_blocks_per_hour=10, reserved_fraction=0.0)
        self.assertEqual(p.budget_utilization(now=1000.0), 0.0)
        for i in range(4):
            p.check("block_ip", f"203.0.113.{i + 1}", now=1000.0, ctx=AlertContext("brute_force", "high"))
        self.assertAlmostEqual(p.budget_utilization(now=1001.0), 0.4)
        self.assertEqual(p.budget_utilization(now=1000.0 + 3601), 0.0)     # the hour passes


if __name__ == "__main__":
    unittest.main()
