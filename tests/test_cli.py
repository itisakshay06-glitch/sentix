import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest

from sentix import cli


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def write_config(d, extra=""):
    db = os.path.join(d, "sm.db")
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE Alerts (Id INTEGER PRIMARY KEY, RuleName TEXT, Severity INTEGER, Status INTEGER,"
                " SourceIp TEXT, Description TEXT, TargetUser TEXT, ThreatTags TEXT)")
    con.execute("INSERT INTO Alerts VALUES (1,'brute_force',2,0,'203.0.113.5','x',NULL,NULL)")
    con.execute("INSERT INTO Alerts VALUES (2,'brute_force',2,0,'203.0.113.6','y',NULL,NULL)")
    con.commit()
    con.close()
    path = os.path.join(d, "sentix.toml")
    with open(path, "w", encoding="utf-8") as f:
        f.write(f'[paths]\nstate_dir = "state"\nalerts_db = "sm.db"\n[signing]\nsecret_key_file = "keys/orchestrator.key"\n'
                f'public_key_file = "keys/orchestrator.pub"\n{extra}')
    return path


class CliTests(unittest.TestCase):
    def test_keygen_writes_keys_prints_no_secret_and_never_overwrites(self):
        d = tempfile.mkdtemp()
        code, out, err = run("keygen", "--out", os.path.join(d, "keys"))
        self.assertEqual(code, 0)
        secret_hex = json.load(open(os.path.join(d, "keys", "orchestrator.key"), encoding="utf-8"))["secret_hex"]
        self.assertNotIn(secret_hex, out + err)
        self.assertEqual(run("keygen", "--out", os.path.join(d, "keys"))[0], 2)

    def test_check_config_accepts_a_good_file_and_explains_risks(self):
        d = tempfile.mkdtemp()
        code, out, err = run("check-config", write_config(d))
        self.assertEqual(code, 0)
        self.assertIn("config OK", out)
        self.assertIn("agent kind = none", out)
        self.assertIn("signing key not found", out)

    def test_check_config_rejects_a_typo_with_a_clear_message(self):
        d = tempfile.mkdtemp()
        code, out, err = run("check-config", write_config(d, "[policy]\nprotected_ranges = []\n"))
        self.assertEqual(code, 2)
        self.assertIn("protected_ranges", err)

    def test_real_firewall_is_called_out_loudly(self):
        from sentix import config
        cfg = config.from_dict({"firewall": {"backend": "windows" if os.name == "nt" else "nftables", "dry_run": False}})
        self.assertTrue(any("REAL firewall" in w for w in cli.warnings_for(cfg)))

    def test_run_refuses_to_start_without_keys(self):
        d = tempfile.mkdtemp()
        code, out, err = run("run", write_config(d), "--once")
        self.assertEqual(code, 2)
        self.assertIn("cannot start", err)

    def test_the_whole_flow_keygen_run_status_checkpoint(self):
        d = tempfile.mkdtemp()
        cfg = write_config(d)
        self.assertEqual(run("keygen", "--out", os.path.join(d, "keys"))[0], 0)
        code, out, err = run("run", cfg, "--once")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out.strip().splitlines()[-1])["alerts"], 2)
        code, out, err = run("checkpoint", cfg)
        self.assertEqual(code, 0, err)
        code, out, err = run("status", cfg)
        report = json.loads(out)
        self.assertEqual(code, 0)
        self.assertTrue(report["audit_chain_ok"] and report["audit_with_checkpoints_ok"])
        self.assertEqual(report["alert_cursor"], 2)

    def test_status_exits_nonzero_when_the_audit_log_was_tampered_with(self):
        d = tempfile.mkdtemp()
        cfg = write_config(d)
        run("keygen", "--out", os.path.join(d, "keys"))
        run("run", cfg, "--once")
        run("checkpoint", cfg)
        audit = os.path.join(d, "state", "audit.jsonl")
        lines = open(audit, encoding="utf-8").read().splitlines()
        open(audit, "w", encoding="utf-8").write(lines[0] + "\n")        # truncate below the checkpoint
        code, out, err = run("status", cfg)
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["audit_with_checkpoints_ok"])

    def test_python_dash_m_sentix_is_wired_up(self):
        import subprocess
        import sys
        r = subprocess.run([sys.executable, "-m", "sentix", "--help"], capture_output=True, text=True,
                           cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.assertEqual(r.returncode, 0)
        self.assertIn("keygen", r.stdout)


if __name__ == "__main__":
    unittest.main()
