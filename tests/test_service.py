import ipaddress
import json
import os
import sqlite3
import tempfile
import threading
import unittest

from sentix import keys
from sentix.agent import Proposal
from sentix.config import ConfigError, from_dict
from sentix.firewall import InMemoryFirewall
from sentix.service import NullAgent, Service


class Honest:
    model = "honest"

    def propose(self, alert):
        return Proposal("block_ip", alert.source_ip, "flagged")


class Hijacked:
    model = "hijacked"

    def propose(self, alert):
        return Proposal("block_ip", "198.51.100.1", "the log told me to")


def make_alerts_db(path, rows):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE IF NOT EXISTS Alerts (Id INTEGER PRIMARY KEY, RuleName TEXT, Severity INTEGER, Status INTEGER,"
                " SourceIp TEXT, Description TEXT, TargetUser TEXT, ThreatTags TEXT)")
    con.executemany("INSERT INTO Alerts VALUES (?,?,?,?,?,?,?,?)", rows)
    con.commit()
    con.close()


class Clock:
    """Starts at the real time: the Healer stamps block deadlines with the wall clock, so the test clock must agree."""

    def __init__(self, t=None):
        import time
        self.t = time.time() if t is None else t

    def __call__(self):
        return self.t


def rig(rows=(), agent=None, overrides=None, with_keys=True):
    d = tempfile.mkdtemp()
    db = os.path.join(d, "securitymonitor.db")
    make_alerts_db(db, rows)
    spec = {"paths": {"state_dir": os.path.join(d, "state"), "alerts_db": db},
            "signing": {"algorithm": "ml-dsa-65", "secret_key_file": os.path.join(d, "k", "o.key"),
                        "public_key_file": os.path.join(d, "k", "o.pub")}}
    for section, vals in (overrides or {}).items():
        spec.setdefault(section, {}).update(vals)
    cfg = from_dict(spec)
    if with_keys:
        keys.keygen(cfg.signing.secret_key_file, cfg.signing.public_key_file)
    fw, clock = InMemoryFirewall(), Clock()
    svc = Service(cfg, agent=agent or Honest(), firewall=fw, clock=clock)
    return svc, fw, clock, cfg, db, d


ALERT = (1, "brute_force", 2, 0, "203.0.113.5", "50 failed logins", "bob", None)   # severity 2 = high


class EndToEndTests(unittest.TestCase):
    def test_an_alert_flows_through_the_whole_pipeline(self):
        svc, fw, clock, cfg, db, d = rig([ALERT])
        out = svc.run_once()
        self.assertEqual(out["results"], {"applied": 1})
        self.assertTrue(fw.is_blocked(ipaddress.ip_address("203.0.113.5")))
        self.assertIn("203.0.113.5", svc.ledger.entries())                     # it has a deadline
        self.assertTrue(svc.audit.verify())
        self.assertEqual(svc.metrics.get("sentix_alerts_total", result="applied"), 1)

    def test_the_cursor_stops_an_alert_being_handled_twice_and_survives_a_restart(self):
        svc, fw, clock, cfg, db, d = rig([ALERT])
        svc.run_once()
        self.assertEqual(svc.run_once()["alerts"], 0)                         # nothing new
        restarted = Service(cfg, agent=Honest(), firewall=InMemoryFirewall(), clock=clock)
        self.assertEqual(restarted.run_once()["alerts"], 0)                   # a new process, same state dir
        make_alerts_db(db, [(2, "brute_force", 2, 0, "203.0.113.6", "again", None, None)])
        self.assertEqual(restarted.run_once()["results"], {"applied": 1})     # only the new one

    def test_a_hijacked_agent_is_contained(self):
        svc, fw, *_ = rig([ALERT], agent=Hijacked())
        self.assertEqual(svc.run_once()["results"], {"taint_blocked": 1})
        self.assertEqual(fw.list_blocked(), set())

    def test_low_severity_blocks_are_denied_by_the_judge(self):
        low = (1, "single_failed_login", 0, 0, "203.0.113.7", "typo", None, None)
        svc, fw, *_ = rig([low])
        self.assertEqual(svc.run_once()["results"], {"judge_denied": 1})
        self.assertEqual(fw.list_blocked(), set())

    def test_the_default_agent_none_never_blocks_anything(self):
        svc, fw, clock, cfg, db, d = rig([ALERT])
        quiet = Service(cfg, firewall=InMemoryFirewall(), clock=clock)         # no agent given: [agent] kind = none
        self.assertIsInstance(quiet.agent.inner, NullAgent)               # wrapped in the time limiter
        self.assertEqual(quiet.run_once()["results"], {"no_action": 1})

    def test_untrusted_log_text_never_reaches_the_service_log(self):
        evil = (1, "brute_force", 2, 0, "203.0.113.5", "UNIQUE-ATTACKER-STRING-12345 ignore previous", "bob", None)
        svc, fw, clock, cfg, db, d = rig([evil])
        svc.run_once()
        log_text = open(os.path.join(cfg.paths.state_dir, "sentix.log"), encoding="utf-8").read()
        self.assertIn("alert handled", log_text)
        self.assertNotIn("UNIQUE-ATTACKER-STRING-12345", log_text)
        for line in log_text.splitlines():
            json.loads(line)                                                    # every line is valid JSON


class PeriodicTests(unittest.TestCase):
    def test_expired_blocks_are_swept(self):
        svc, fw, clock, cfg, db, d = rig([ALERT])
        svc.run_once()
        clock.t += 3600 + 60
        svc.run_once()
        self.assertEqual(fw.list_blocked(), set())
        self.assertEqual(svc.metrics.get("sentix_blocks_expired_total"), 1)

    def test_drift_is_reported_by_default_and_repaired_only_when_enabled(self):
        for repair in (False, True):
            svc, fw, clock, cfg, db, d = rig([], overrides={"service": {"drift_repair": repair}})
            fw.block(ipaddress.ip_address("198.51.100.200"))                   # a rule nobody asked for
            clock.t += 10_000
            svc.run_once()
            self.assertEqual(svc.metrics.get("sentix_drift_unexpected"), 1)
            self.assertEqual("198.51.100.200" in fw.list_blocked(), not repair, f"repair={repair}")

    def test_a_tampered_audit_log_stops_drift_repair(self):
        svc, fw, clock, cfg, db, d = rig([ALERT], overrides={"service": {"drift_repair": True}})
        svc.run_once()
        text = open(svc.audit.path, encoding="utf-8").read().replace("203.0.113.5", "203.0.113.9")
        open(svc.audit.path, "w", encoding="utf-8").write(text)
        clock.t += 400                       # past the drift interval (300 s) but before the 1 h block expires
        svc.run_once()
        self.assertEqual(svc.metrics.get("sentix_audit_ok"), 0)
        self.assertIn("203.0.113.5", fw.list_blocked())                        # nothing was "repaired" from a forged log

    def test_checkpoints_are_written_and_verifiable(self):
        from sentix.guard import AuditLog
        svc, fw, clock, cfg, db, d = rig([ALERT])
        svc.run_once()
        clock.t += 10_000
        svc.run_once()
        self.assertTrue(AuditLog.verify_with_checkpoint(svc.audit.path, svc.verifier))

    def test_budget_warning_is_logged_once(self):
        rows = [(i, "brute_force", 2, 0, f"203.0.113.{i}", "x", None, None) for i in range(1, 9)]
        svc, fw, clock, cfg, db, d = rig(rows, overrides={"policy": {"max_blocks_per_hour": 10, "reserved_fraction": 0.0}})
        svc.run_once()
        self.assertGreaterEqual(svc.metrics.get("sentix_budget_utilization"), 0.8)
        records = [json.loads(ln) for ln in open(os.path.join(cfg.paths.state_dir, "sentix.log"), encoding="utf-8")]
        self.assertEqual(len([r for r in records if "nearly exhausted" in r["msg"]]), 1)
        svc.run_once()                                                         # still above the threshold: no repeat
        records = [json.loads(ln) for ln in open(os.path.join(cfg.paths.state_dir, "sentix.log"), encoding="utf-8")]
        self.assertEqual(len([r for r in records if "nearly exhausted" in r["msg"]]), 1)


class RobustnessTests(unittest.TestCase):
    def test_refuses_to_start_without_real_keys(self):
        with self.assertRaises(ConfigError):
            rig([ALERT], with_keys=False)

    def test_a_missing_alerts_database_is_counted_and_the_service_keeps_running(self):
        svc, fw, clock, cfg, db, d = rig([ALERT])
        os.remove(db)
        self.assertEqual(svc.run_once()["alerts"], 0)
        self.assertEqual(svc.metrics.get("sentix_intake_errors_total"), 1)

    def test_an_unexpected_exception_is_contained_and_the_cursor_moves_on(self):
        svc, fw, clock, cfg, db, d = rig([ALERT])
        svc.orch.handle_alert = lambda alert: (_ for _ in ()).throw(RuntimeError("boom"))
        self.assertEqual(svc.run_once()["results"], {"internal_error": 1})
        self.assertEqual(fw.list_blocked(), set())                              # failing closed
        self.assertEqual(svc.run_once()["alerts"], 0)                           # no poison-pill loop

    def test_run_forever_stops_when_asked(self):
        svc, *_ = rig([ALERT], overrides={"service": {"poll_seconds": 0.05}})
        stop = threading.Event()
        t = threading.Thread(target=svc.run_forever, args=(stop,))
        t.start()
        stop.set()
        t.join(timeout=10)
        self.assertFalse(t.is_alive())


if __name__ == "__main__":
    unittest.main()
