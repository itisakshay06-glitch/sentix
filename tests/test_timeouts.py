import os
import tempfile
import threading
import time
import unittest

from sentix import keys
from sentix.agent import Alert, Proposal
from sentix.config import ConfigError, from_dict
from sentix.firewall import InMemoryFirewall
from sentix.judge import Verdict
from sentix.service import LimitedAgent, LimitedJudge, Service, TimeLimited


class Slow:
    model = "slow"

    def __init__(self, seconds):
        self.seconds = seconds

    def propose(self, alert):
        time.sleep(self.seconds)
        return Proposal("block_ip", alert.source_ip, "late")

    def review(self, alert, proposal):
        time.sleep(self.seconds)
        return Verdict(True, "late")


ALERT = Alert("sm-1", "203.0.113.5", "brute_force", "high", "x")


class LimiterTests(unittest.TestCase):
    def test_a_fast_call_returns_its_value(self):
        self.assertEqual(TimeLimited(5).call(lambda a, b: a + b, 2, 3), 5)

    def test_a_slow_call_is_abandoned_quickly(self):
        hits = []
        t0 = time.time()
        with self.assertRaises(TimeoutError):
            TimeLimited(0.2, lambda: hits.append(1)).call(time.sleep, 5)
        self.assertLess(time.time() - t0, 2)
        self.assertEqual(hits, [1])

    def test_exceptions_from_the_call_propagate_unchanged(self):
        def boom():
            raise ValueError("bad")
        with self.assertRaises(ValueError):
            TimeLimited(5).call(boom)

    def test_abandoned_workers_are_daemon_threads_and_do_not_block_exit(self):
        before = threading.active_count()
        with self.assertRaises(TimeoutError):
            TimeLimited(0.05).call(time.sleep, 1)
        self.assertTrue(all(t.daemon for t in threading.enumerate() if t.name != "MainThread" and t.is_alive()
                            and t.ident != threading.get_ident()) or threading.active_count() >= before)

    def test_agent_and_judge_wrappers_fail_closed(self):
        lim = TimeLimited(0.1)
        with self.assertRaises(TimeoutError):
            LimitedAgent(Slow(3), lim).propose(ALERT)
        v = LimitedJudge(Slow(3), lim).review(ALERT, Proposal("block_ip", "203.0.113.5", ""))
        self.assertFalse(v.allow)
        self.assertIn("timed out", v.reason)


class ServiceTimeoutTests(unittest.TestCase):
    def make(self, agent, timeout=0.3):
        import sqlite3
        d = tempfile.mkdtemp()
        db = os.path.join(d, "sm.db")
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE Alerts (Id INTEGER PRIMARY KEY, RuleName TEXT, Severity INTEGER, Status INTEGER,"
                    " SourceIp TEXT, Description TEXT, TargetUser TEXT, ThreatTags TEXT)")
        con.executemany("INSERT INTO Alerts VALUES (?,?,?,?,?,?,?,?)",
                        [(1, "brute_force", 2, 0, "203.0.113.5", "x", None, None),
                         (2, "brute_force", 2, 0, "203.0.113.6", "y", None, None)])
        con.commit()
        con.close()
        cfg = from_dict({"paths": {"state_dir": os.path.join(d, "st"), "alerts_db": db},
                         "signing": {"secret_key_file": os.path.join(d, "k.key"), "public_key_file": os.path.join(d, "k.pub")},
                         "agent": {"timeout_seconds": timeout}})
        keys.keygen(cfg.signing.secret_key_file, cfg.signing.public_key_file)
        return Service(cfg, agent=agent, firewall=InMemoryFirewall())

    def test_one_stuck_model_call_does_not_stall_the_pipeline(self):
        svc = self.make(Slow(5), timeout=0.3)
        t0 = time.time()
        out = svc.run_once()
        self.assertLess(time.time() - t0, 5)                                   # not 10 s of waiting
        self.assertEqual(out["results"], {"agent_error": 2})                   # both alerts were still processed
        self.assertEqual(svc.fw.list_blocked(), set())                         # and nothing was blocked
        self.assertEqual(svc.metrics.get("sentix_model_timeouts_total"), 2)
        self.assertEqual(svc.run_once()["alerts"], 0)                          # the cursor moved past them

    def test_a_fast_agent_is_unaffected(self):
        svc = self.make(Slow(0.0), timeout=5)
        self.assertEqual(svc.run_once()["results"], {"applied": 2})

    def test_timeout_is_validated(self):
        for bad in (0, -1, 601):
            with self.assertRaises(ConfigError):
                from_dict({"agent": {"timeout_seconds": bad}})


if __name__ == "__main__":
    unittest.main()
