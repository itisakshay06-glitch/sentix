import ipaddress
import os
import tempfile
import unittest

from sentix.drift import desired_from_audit, reconcile, snapshot
from sentix.firewall import InMemoryFirewall, WindowsFirewall, parse_netsh_rule_names
from sentix.guard import AuditLog, CommandVerifier, HmacSigner, sign_command
from sentix.healing import Healer
from sentix.policy import Policy
from sentix.probes import all_of, dns_probe, tcp_probe

IP = ipaddress.ip_address("203.0.113.5")


class Flaky(InMemoryFirewall):
    """Chaos wrapper: inject failures at chosen points."""

    def __init__(self, fail_block=False, fail_unblock=False, lie_is_blocked=False, crash_after_block=False):
        super().__init__()
        self.fail_block, self.fail_unblock = fail_block, fail_unblock
        self.lie, self.crash_after_block = lie_is_blocked, crash_after_block

    def block(self, ip):
        if self.fail_block:
            raise RuntimeError("netsh failed")
        super().block(ip)
        if self.crash_after_block:
            raise RuntimeError("crashed after applying")

    def unblock(self, ip):
        if self.fail_unblock:
            raise RuntimeError("unblock failed")
        super().unblock(ip)

    def is_blocked(self, ip):
        return False if self.lie else super().is_blocked(ip)


def rig(fw, health=lambda: True):
    s = HmacSigner(b"k" * 32)
    audit = AuditLog(os.path.join(tempfile.mkdtemp(), "audit.jsonl"))
    return s, audit, Healer(fw, Policy(), CommandVerifier(s), audit, health)


class ChaosTests(unittest.TestCase):
    def test_backend_error_on_block_rolls_back(self):
        fw = Flaky(fail_block=True)
        s, audit, h = rig(fw)
        self.assertEqual(h.handle(sign_command(s, "block_ip", str(IP), "n1")), "rolled_back")
        self.assertFalse(fw.rules)
        self.assertTrue(audit.verify())

    def test_crash_after_apply_is_undone(self):
        fw = Flaky(crash_after_block=True)
        s, _, h = rig(fw)
        self.assertEqual(h.handle(sign_command(s, "block_ip", str(IP), "n1")), "rolled_back")
        self.assertFalse(fw.rules)

    def test_verification_lie_triggers_rollback(self):
        fw = Flaky(lie_is_blocked=True)
        s, _, h = rig(fw)
        self.assertEqual(h.handle(sign_command(s, "block_ip", str(IP), "n1")), "rolled_back")
        self.assertFalse(fw.rules)

    def test_failed_probe_rolls_back(self):
        fw = Flaky()
        s, _, h = rig(fw, health=all_of(lambda: True, lambda: False))
        self.assertEqual(h.handle(sign_command(s, "block_ip", str(IP), "n1")), "rolled_back")
        self.assertFalse(fw.rules)

    def test_rollback_failure_is_reported_not_hidden(self):
        fw = Flaky(fail_unblock=True)
        s, audit, h = rig(fw, health=lambda: False)
        self.assertEqual(h.handle(sign_command(s, "block_ip", str(IP), "n1")), "rollback_failed")
        self.assertTrue(fw.rules)  # still blocked; drift repair will find it
        self.assertTrue(audit.verify())

    def test_unblock_backend_error_reported(self):
        fw = Flaky(fail_unblock=True)
        s, _, h = rig(fw)
        self.assertEqual(h.handle(sign_command(s, "unblock_ip", str(IP), "n1")), "rolled_back")


class ProbeTests(unittest.TestCase):
    def test_all_of(self):
        self.assertTrue(all_of(lambda: True, lambda: True)())
        self.assertFalse(all_of(lambda: True, lambda: False)())
        self.assertFalse(all_of(lambda: 1 / 0)())  # raising probe fails closed

    def test_tcp_probe_closed_port_fails(self):
        self.assertFalse(tcp_probe("127.0.0.1", 1, timeout=0.3)())

    def test_dns_probe_garbage_fails(self):
        self.assertFalse(dns_probe("no-such-host.invalid")())


class DriftTests(unittest.TestCase):
    def test_reconcile_repairs_missing_and_unexpected(self):
        fw = InMemoryFirewall()
        fw.block(ipaddress.ip_address("203.0.113.9"))        # nobody asked for this
        rep = reconcile(fw, {"203.0.113.5"})
        self.assertEqual(rep.missing, {"203.0.113.5"})
        self.assertEqual(rep.unexpected, {"203.0.113.9"})
        self.assertEqual(fw.list_blocked(), {"203.0.113.5"})
        self.assertTrue(reconcile(fw, {"203.0.113.5"}).clean)

    def test_report_only_mode_changes_nothing(self):
        fw = InMemoryFirewall()
        rep = reconcile(fw, {"203.0.113.5"}, repair=False)
        self.assertFalse(rep.clean)
        self.assertEqual(fw.list_blocked(), set())

    def test_desired_state_from_audit_replay(self):
        fw = InMemoryFirewall()
        s, audit, h = rig(fw)
        h.handle(sign_command(s, "block_ip", "203.0.113.5", "n1"))
        h.handle(sign_command(s, "block_ip", "203.0.113.6", "n2"))
        h.handle(sign_command(s, "unblock_ip", "203.0.113.5", "n3"))
        self.assertEqual(desired_from_audit(audit.path), {"203.0.113.6"})

    def test_tampered_audit_refused(self):
        fw = InMemoryFirewall()
        s, audit, h = rig(fw)
        h.handle(sign_command(s, "block_ip", "203.0.113.5", "n1"))
        with open(audit.path, "r+", encoding="utf-8") as f:
            data = f.read().replace("203.0.113.5", "203.0.113.7")
            f.seek(0)
            f.write(data)
            f.truncate()
        with self.assertRaises(ValueError):
            desired_from_audit(audit.path)

    def test_snapshot_and_restore(self):
        fw = InMemoryFirewall()
        fw.block(IP)
        good = snapshot(fw)
        fw.unblock(IP)
        fw.block(ipaddress.ip_address("203.0.113.66"))
        reconcile(fw, good)
        self.assertEqual(fw.list_blocked(), {"203.0.113.5"})


class WindowsBackendTests(unittest.TestCase):
    SAMPLE = (
        "Rule Name:                            sentix-block-203.0.113.5\n"
        "----------------------------------------------------------------------\n"
        "Enabled:                              Yes\n\n"
        "Rule Name:                            Core Networking - DNS (UDP-Out)\n"
        "----------------------------------------------------------------------\n\n"
        "Rule Name:                            sentix-block-2001:db8::5\n"
        "----------------------------------------------------------------------\n"
    )

    def test_parse_only_sentix_rules(self):
        self.assertEqual(parse_netsh_rule_names(self.SAMPLE, "sentix-block-"),
                         {"203.0.113.5", "2001:db8::5"})

    def test_dry_run_tracks_state_and_runs_nothing(self):
        fw = WindowsFirewall(dry_run=True)
        fw.block(IP)
        fw.block(ipaddress.ip_address("203.0.113.6"))
        fw.unblock(IP)
        self.assertEqual(fw.list_blocked(), {"203.0.113.6"})
        self.assertTrue(all(a[0] == "netsh" for a in fw.log))  # list args, never a shell string


if __name__ == "__main__":
    unittest.main()
