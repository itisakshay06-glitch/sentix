"""Firewall backends. Real backend defaults to dry-run so nothing changes by accident."""
from __future__ import annotations

import ipaddress
import subprocess
from typing import Protocol


class Firewall(Protocol):
    def block(self, ip: ipaddress._BaseAddress) -> None: ...
    def unblock(self, ip: ipaddress._BaseAddress) -> None: ...
    def is_blocked(self, ip: ipaddress._BaseAddress) -> bool: ...
    def list_blocked(self) -> set[str]: ...


class InMemoryFirewall:
    """For tests and demos."""

    def __init__(self) -> None:
        self.rules: set[str] = set()

    def block(self, ip) -> None:
        self.rules.add(str(ip))

    def unblock(self, ip) -> None:
        self.rules.discard(str(ip))

    def is_blocked(self, ip) -> bool:
        if str(ip) in self.rules:
            return True
        if isinstance(ip, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            return False
        return any("/" in r and ip.version == ipaddress.ip_network(r).version and ip in ipaddress.ip_network(r)
                   for r in self.rules)  # an address inside a blocked network is blocked

    def list_blocked(self) -> set[str]:
        return set(self.rules)


def parse_nft_elements(text: str) -> set[str]:
    """Targets from `nft -j list set ...` JSON. Garbage or unexpected shapes give an empty set, never an exception.

    Elements can be plain addresses, {"prefix": {"addr", "len"}} or {"range": [first, last]}. A full-length prefix
    is reported as the bare address so it matches what `block()` was given."""
    import json
    out: set[str] = set()
    try:
        items = json.loads(text).get("nftables") or []
    except (ValueError, AttributeError, TypeError):
        return out
    for item in items if isinstance(items, list) else []:
        elems = (item.get("set") or {}).get("elem", []) if isinstance(item, dict) else []
        for e in elems if isinstance(elems, list) else []:
            if isinstance(e, str):
                try:
                    out.add(str(ipaddress.ip_address(e)))
                except ValueError:
                    pass
            elif isinstance(e, dict) and isinstance(e.get("prefix"), dict):
                p = e["prefix"]
                try:
                    net = ipaddress.ip_network(f"{p['addr']}/{p['len']}", strict=False)
                    out.add(str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net))
                except (KeyError, ValueError, TypeError):
                    pass
            elif isinstance(e, dict) and isinstance(e.get("range"), list) and len(e["range"]) == 2:
                try:
                    a, b = (ipaddress.ip_address(x) for x in e["range"])
                    if a == b:
                        out.add(str(a))
                except ValueError:
                    pass
    return out


class NftablesFirewall:
    """Linux nftables backend. Blocks live in two interval sets (blocked4, blocked6) in their own table, so
    nothing outside the `sentix` table is ever touched. Commands are argument lists, never shell strings.

    STATUS: verified in dry-run and against sample `nft -j` output. NOT yet run against a real Linux kernel."""

    TABLE = ("inet", "sentix")
    SETUP = """add table inet sentix
add set inet sentix blocked4 { type ipv4_addr; flags interval; }
add set inet sentix blocked6 { type ipv6_addr; flags interval; }
add chain inet sentix input { type filter hook input priority -10; policy accept; }
add chain inet sentix output { type filter hook output priority -10; policy accept; }
add rule inet sentix input ip saddr @blocked4 drop
add rule inet sentix input ip6 saddr @blocked6 drop
add rule inet sentix output ip daddr @blocked4 drop
add rule inet sentix output ip6 daddr @blocked6 drop
"""

    def __init__(self, dry_run: bool = True, nft: str = "nft") -> None:
        self.dry_run, self.nft = dry_run, nft
        self.log: list[list[str]] = []
        self._ready = False
        self._sim: set[str] = set()        # dry-run state derived from the commands that would have run

    def _run(self, args: list[str], stdin: str | None = None):
        self.log.append(args)
        if self.dry_run:
            return 0, ""
        r = subprocess.run(args, input=stdin, capture_output=True, text=True)
        return r.returncode, r.stdout

    def _ensure(self) -> None:
        if self._ready:
            return
        if self.dry_run:                       # show what a first real run would do, exactly once
            self.log.append([self.nft, "-f", "-"])
            self._ready = True
            return
        if self._run([self.nft, "list", "table", *self.TABLE])[0] != 0:      # create once, atomically
            rc, _ = self._run([self.nft, "-f", "-"], stdin=self.SETUP)
            if rc != 0:
                raise RuntimeError("could not create the sentix nftables table")
        self._ready = True

    @staticmethod
    def _set_for(target) -> str:
        return "blocked6" if target.version == 6 else "blocked4"

    def block(self, ip) -> None:
        self._ensure()
        rc, _ = self._run([self.nft, "add", "element", *self.TABLE, self._set_for(ip), "{", str(ip), "}"])
        if rc != 0:
            raise RuntimeError(f"nft add element failed (rc={rc})")
        self._sim.add(str(ip))

    def unblock(self, ip) -> None:
        self._ensure()
        if not self.is_blocked(ip):
            return
        self._run([self.nft, "delete", "element", *self.TABLE, self._set_for(ip), "{", str(ip), "}"])
        self._sim.discard(str(ip))

    def list_blocked(self) -> set[str]:
        if self.dry_run:
            return set(self._sim)
        self._ensure()
        found: set[str] = set()
        for s in ("blocked4", "blocked6"):
            rc, out = self._run([self.nft, "-j", "list", "set", *self.TABLE, s])
            if rc == 0:
                found |= parse_nft_elements(out)
        return found

    def is_blocked(self, ip) -> bool:
        listed = self.list_blocked()
        if str(ip) in listed:
            return True
        if isinstance(ip, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            return False
        return any("/" in r and ip.version == ipaddress.ip_network(r).version and ip in ipaddress.ip_network(r)
                   for r in listed)


def parse_netsh_rule_names(output: str, prefix: str) -> set[str]:
    """Extract targets from `netsh advfirewall firewall show rule name=all` output.

    Language-independent: the field label ("Rule Name", "Regelname", ...) is localized, but the rule
    name is always the FIRST line of a block and is followed by a dashed separator line. So match
    "<any label>: <prefix><target>" only when a separator follows, which also stops a Description
    line from faking a rule."""
    import re
    found: set[str] = set()
    label = re.compile(rf"^[^:：]+[:：][ \t]+{re.escape(prefix)}(\S+)[ \t]*$")
    for block in re.split(r"\n[ \t]*\n", output.replace("\r\n", "\n").strip("\n")):
        lines = block.split("\n")
        # A rule block is: first line = name, second line = dashed separator. Anything else
        # (a Description line, a localized heading) is ignored.
        if len(lines) >= 2 and re.fullmatch(r"-{5,}[ \t]*", lines[1]):
            m = label.match(lines[0])
            if m:
                found.add(m.group(1))
    return found


class WindowsFirewall:
    """Windows Defender Firewall via netsh. Needs an elevated process when dry_run=False."""

    PREFIX = "sentix-block-"

    def __init__(self, dry_run: bool = True) -> None:
        self.dry_run = dry_run
        self.log: list[list[str]] = []

    def _run(self, args: list[str]) -> int:
        self.log.append(args)
        if self.dry_run:
            return 0
        # List args, no shell: the ip was already parsed by ipaddress.
        return subprocess.run(args, capture_output=True, text=True).returncode

    def block(self, ip) -> None:
        name = f"name={self.PREFIX}{ip}"
        for direction in ("in", "out"):
            rc = self._run(["netsh", "advfirewall", "firewall", "add", "rule", name,
                            f"dir={direction}", "action=block", f"remoteip={ip}"])
            if rc != 0:
                raise RuntimeError(f"netsh add rule failed ({direction}) rc={rc}")

    def unblock(self, ip) -> None:
        self._run(["netsh", "advfirewall", "firewall", "delete", "rule",
                   f"name={self.PREFIX}{ip}"])

    def list_blocked(self) -> set[str]:
        if self.dry_run:  # derive state from the commands that WOULD have run
            state: set[str] = set()
            for a in self.log:
                name = next((x for x in a if x.startswith(f"name={self.PREFIX}")), None)
                if name is None:
                    continue
                ip = name[len(f"name={self.PREFIX}"):]
                if "add" in a:
                    state.add(ip)
                elif "delete" in a:
                    state.discard(ip)
            return state
        r = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
                           capture_output=True, text=True)
        return parse_netsh_rule_names(r.stdout, self.PREFIX)

    def is_blocked(self, ip) -> bool:
        if self.dry_run:
            return any(f"name={self.PREFIX}{ip}" in a for a in self.log if "add" in a)
        r = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule",
                            f"name={self.PREFIX}{ip}"], capture_output=True, text=True)
        return r.returncode == 0 and "No rules match" not in r.stdout
