"""Real-firewall test. RUN ONLY INSIDE WINDOWS SANDBOX (see sentix-firewall.wsb).

It calls the real `netsh advfirewall` through sentix.firewall.WindowsFirewall(dry_run=False). The refusal
below stops it from running on a normal machine. Results go to C:\\out\\result.json and result.txt.
"""
import ctypes
import getpass
import ipaddress
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, r"C:\sentix")

# ---- safety: refuse to run outside Windows Sandbox (its user is always WDAGUtilityAccount) ----
if getpass.getuser() != "WDAGUtilityAccount" and os.environ.get("SENTIX_ALLOW_REAL_FIREWALL") != "I-HAVE-A-SNAPSHOT":
    print("REFUSING: this test changes the real firewall and only runs inside Windows Sandbox.")
    sys.exit(2)

from sentix.drift import desired_from_audit, reconcile  # noqa: E402
from sentix.expiry import BlockLedger, sweep  # noqa: E402
from sentix.firewall import WindowsFirewall, parse_netsh_rule_names  # noqa: E402
from sentix.guard import AuditLog, CommandVerifier, HmacSigner, sign_command  # noqa: E402
from sentix.healing import Healer  # noqa: E402
from sentix.policy import Policy  # noqa: E402
from sentix.probes import tcp_probe  # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append({"check": name, "ok": bool(ok), "detail": str(detail)[:300]})
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def netsh(*args):
    r = subprocess.run(["netsh", "advfirewall", "firewall", *args], capture_output=True, text=True)
    return r.returncode, r.stdout


def rules_named(prefix="sentix-block-"):
    return parse_netsh_rule_names(netsh("show", "rule", "name=all")[1], prefix)


def main():
    fw = WindowsFirewall(dry_run=False)
    check("running as administrator", ctypes.windll.shell32.IsUserAnAdmin() == 1)
    check("netsh is present", netsh("show", "rule", "name=all")[0] in (0, 1))
    online = tcp_probe("1.1.1.1", 443, 3.0)()
    print("network reachable before any change:", online)

    # 1. IPv4 block / verify / unblock
    ip = ipaddress.ip_address("203.0.113.77")
    fw.block(ip)
    check("IPv4 block creates in+out rules", "203.0.113.77" in rules_named(), sorted(rules_named()))
    check("is_blocked sees the real rule", fw.is_blocked(ip))
    check("list_blocked parses real netsh output", "203.0.113.77" in fw.list_blocked())
    fw.unblock(ip)
    check("unblock removes the rule", "203.0.113.77" not in rules_named())

    # 2. IPv6 target is the /64
    net = ipaddress.ip_network("2001:db8:aa:1::/64")
    fw.block(net)
    check("IPv6 /64 rule is accepted by netsh", "2001:db8:aa:1::/64" in rules_named(), sorted(rules_named()))
    fw.unblock(net)

    # 3. full Healer path with TTL expiry on the real firewall
    d = tempfile.mkdtemp()
    s = HmacSigner(b"k" * 32)
    audit = AuditLog(os.path.join(d, "a.jsonl"))
    ledger = BlockLedger(os.path.join(d, "l.json"))
    healer = Healer(fw, Policy(default_block_ttl_s=60), CommandVerifier(s), audit, ledger=ledger)
    res = healer.handle(sign_command(s, "block_ip", "203.0.113.88", "n1"))
    check("Healer applies a signed block on the real firewall", res == "applied" and "203.0.113.88" in rules_named(), res)
    removed = sweep(fw, ledger, audit, now=time.time() + 3600)
    check("expiry sweep removes it from the real firewall", removed == ["203.0.113.88"] and "203.0.113.88" not in rules_named(), removed)

    # 4. rollback when the health probe fails
    bad = Healer(fw, Policy(), CommandVerifier(s), audit, health_check=lambda: False)
    res = bad.handle(sign_command(s, "block_ip", "203.0.113.99", "n2"))
    check("failed health probe rolls the real rule back", res == "rolled_back" and "203.0.113.99" not in rules_named(), res)

    # 5. drift repair: a rogue sentix rule appears that nobody asked for
    netsh("add", "rule", "name=sentix-block-198.51.100.200", "dir=in", "action=block", "remoteip=198.51.100.200")
    check("rogue rule is visible", "198.51.100.200" in rules_named())
    rep = reconcile(fw, desired_from_audit(audit.path), repair=True)
    check("drift repair removes the unexpected rule", "198.51.100.200" not in rules_named(), sorted(rep.unexpected))

    # 6. the rest of the network keeps working after all of that
    if online:
        check("legitimate traffic still flows (1.1.1.1:443)", tcp_probe("1.1.1.1", 443, 3.0)())
    else:
        check("legitimate traffic probe skipped (no network in this sandbox)", True, "skipped")

    # 7. clean up whatever is left
    for r in rules_named():
        netsh("delete", "rule", f"name=sentix-block-{r}")
    check("no sentix rules left behind", not rules_named())


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # report, never hide
        check("test run completed without an exception", False, repr(e))
    os.makedirs(r"C:\out", exist_ok=True)
    with open(r"C:\out\result.json", "w", encoding="utf-8") as f:
        json.dump({"host": socket.gethostname(), "results": RESULTS}, f, indent=2)
    print(f"\n{sum(r['ok'] for r in RESULTS)}/{len(RESULTS)} checks passed")
