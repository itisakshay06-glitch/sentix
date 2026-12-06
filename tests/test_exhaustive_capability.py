"""Exhaustive verification of the REAL capability and policy code over a complete bounded universe.

This is not a proof for all 2**32 addresses (a theorem prover would give that; Z3 could not be loaded on the
development machine, see docs/FORMAL.md). It is a complete truth table over a closed universe, run against the actual
implementation, not a model of it:
  * every IPv4 address in 203.0.113.0/24 against EVERY network inside it, prefixes /24 through /32 (511 networks);
  * every prefix length from /0 to /32 for the mint limit, and /0 to /128 for IPv6;
  * every use limit 1..10, with the in-memory and the SQLite-backed checker;
  * a dense integer grid of issue time, lifetime and clock, including both boundaries and the clock-skew allowance;
  * the policy's protected-range check for every network against every address, and the IPv6 /64 widening rule.
A single wrong bit in a mask, an off-by-one in a boundary, or a use that is allowed twice fails one of these.
"""
import ipaddress
import os
import tempfile
import unittest

from sentix.capability import MAX_CLOCK_SKEW_S, CapabilityChecker, CapabilityDenied, mint
from sentix.guard import HmacSigner
from sentix.policy import Policy, PolicyViolation
from sentix.state import StateStore

S = HmacSigner(b"k" * 32)
BASE = int(ipaddress.ip_address("203.0.113.0"))
ALL_IPS = [ipaddress.ip_address(BASE + i) for i in range(256)]


def universe_networks():
    for p in range(24, 33):
        for k in range(2 ** (p - 24)):
            yield ipaddress.ip_network((BASE + k * 2 ** (32 - p), p))


def authorizes(cap, action, ip, now=None):
    try:
        CapabilityChecker(S).authorize(cap, action, str(ip), now=now)
        return True
    except CapabilityDenied:
        return False


class ScopeTruthTable(unittest.TestCase):
    def test_every_address_against_every_network_in_the_universe(self):
        nets, checks, wrong = list(universe_networks()), 0, []
        self.assertEqual(len(nets), 511)
        for net in nets:
            cap = mint(S, "block_ip", str(net), "alert-1")
            for ip in ALL_IPS:
                checks += 1
                if authorizes(cap, "block_ip", ip) != (ip in net):
                    wrong.append((str(net), str(ip)))
        self.assertEqual(wrong, [])
        self.assertEqual(checks, 511 * 256)

    def test_addresses_outside_the_universe_are_never_authorized(self):
        outside = [ipaddress.ip_address(x) for x in
                   ("203.0.112.255", "203.0.114.0", "203.0.113.0".replace("203", "204"), "0.0.0.0",
                    "255.255.255.255", "10.0.0.1", "::1", "2001:db8::1", "::ffff:203.0.113.5")]
        for net in universe_networks():
            cap = mint(S, "block_ip", str(net), "a")
            for ip in outside:
                self.assertFalse(authorizes(cap, "block_ip", ip), (str(net), str(ip)))

    def test_a_token_never_authorizes_more_addresses_than_its_prefix_allows(self):
        for net in universe_networks():
            cap = mint(S, "block_ip", str(net), "a")
            allowed = sum(authorizes(cap, "block_ip", ip) for ip in ALL_IPS)
            self.assertEqual(allowed, net.num_addresses)
            self.assertLessEqual(allowed, 256)                          # the /24 floor: never a whole subnet bigger than that


class MintLimits(unittest.TestCase):
    def test_every_ipv4_prefix_length(self):
        for p in range(0, 33):
            net = ipaddress.ip_network((BASE & ~(2 ** (32 - p) - 1) & 0xFFFFFFFF, p))
            if p < 24:
                with self.assertRaises(ValueError, msg=f"/{p}"):
                    mint(S, "block_ip", str(net), "a")
            else:
                mint(S, "block_ip", str(net), "a")

    def test_every_ipv6_prefix_length(self):
        base = int(ipaddress.ip_address("2001:db8:aa:1::"))
        for p in range(0, 129):
            net = ipaddress.ip_network((base & ~(2 ** (128 - p) - 1) & (2 ** 128 - 1), p))
            if p < 64:
                with self.assertRaises(ValueError, msg=f"/{p}"):
                    mint(S, "block_ip", str(net), "a")
            else:
                mint(S, "block_ip", str(net), "a")


class UseLimits(unittest.TestCase):
    def test_exactly_max_uses_succeed_for_every_limit_in_memory(self):
        for max_uses in range(1, 11):
            cap, checker, ok = mint(S, "block_ip", "203.0.113.5", "a", max_uses=max_uses), CapabilityChecker(S), 0
            for _ in range(max_uses * 2 + 3):
                try:
                    checker.authorize(cap, "block_ip", "203.0.113.5")
                    ok += 1
                except CapabilityDenied:
                    pass
            self.assertEqual(ok, max_uses, max_uses)

    def test_exactly_max_uses_succeed_for_every_limit_with_the_durable_store_across_restarts(self):
        for max_uses in range(1, 11):
            path = os.path.join(tempfile.mkdtemp(), "s.db")
            cap, ok = mint(S, "block_ip", "203.0.113.5", "a", max_uses=max_uses), 0
            for _ in range(max_uses * 2 + 3):
                checker = CapabilityChecker(S, store=StateStore(path))          # a "restart" before every attempt
                try:
                    checker.authorize(cap, "block_ip", "203.0.113.5")
                    ok += 1
                except CapabilityDenied:
                    pass
            self.assertEqual(ok, max_uses, max_uses)


class TimeGrid(unittest.TestCase):
    def test_validity_window_over_a_dense_grid_including_both_boundaries(self):
        wrong = []
        for issued in range(0, 6):
            for ttl in range(1, 6):
                cap = mint(S, "block_ip", "203.0.113.5", "a", ttl_s=float(ttl), now=float(issued))
                for now in range(-8, 16):
                    expected = (issued <= now + MAX_CLOCK_SKEW_S) and (now < issued + ttl)
                    if authorizes(cap, "block_ip", "203.0.113.5", now=float(now)) != expected:
                        wrong.append((issued, ttl, now))
        self.assertEqual(wrong, [])


class ActionBinding(unittest.TestCase):
    def test_only_the_exact_action_is_authorized(self):
        cap = mint(S, "block_ip", "203.0.113.5", "a")
        for action in ("block_ip", "unblock_ip", "BLOCK_IP", "block_ip ", "", "flush_rules", "block_ip\n"):
            self.assertEqual(authorizes(cap, action, "203.0.113.5"), action == "block_ip", repr(action))


class PolicyProtectedRanges(unittest.TestCase):
    def test_ipv4_every_protected_network_against_every_address(self):
        wrong = []
        for net in universe_networks():
            policy_args = {"protected": [str(net)], "max_blocks_per_hour": 10 ** 9, "reserved_fraction": 0.0}
            for ip in ALL_IPS:
                try:
                    Policy(**policy_args).check("unblock_ip", str(ip))      # unblock: no budget side effects
                    rejected = False
                except PolicyViolation:
                    rejected = True
                if rejected != (ip in net):
                    wrong.append((str(net), str(ip)))
        self.assertEqual(wrong, [])

    def test_ipv6_widening_to_the_64_never_swallows_a_protected_address(self):
        """A protected network of ANY length from /60 to /128 must veto blocking any host whose /64 touches it.
        Expected value uses independent integer arithmetic, not the ipaddress overlap method the code uses."""
        base = int(ipaddress.ip_address("2001:db8::"))
        hosts, protected, wrong = [], [], []
        for block in range(16):                                              # sixteen adjacent /64 networks
            b = base + (block << 64)
            hosts += [b, b + 1, b + (1 << 63), b + (1 << 64) - 1]
            for plen in (60, 61, 62, 63, 64):
                protected.append(ipaddress.ip_network((b & ~((1 << (128 - plen)) - 1), plen)))
            for plen in (65, 80, 96, 120, 127, 128):
                protected.append(ipaddress.ip_network((b & ~((1 << (128 - plen)) - 1), plen)))
        for pnet in protected:
            for h in hosts:
                m = min(pnet.prefixlen, 64)
                expected = (int(pnet.network_address) >> (128 - m)) == (h >> (128 - m))
                try:
                    Policy(protected=[str(pnet)]).check("block_ip", str(ipaddress.ip_address(h)))
                    rejected = False
                except PolicyViolation:
                    rejected = True
                if rejected != expected:
                    wrong.append((str(pnet), str(ipaddress.ip_address(h))))
        self.assertEqual(wrong, [])


if __name__ == "__main__":
    unittest.main()
