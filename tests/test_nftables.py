import ipaddress
import json
import unittest

from sentix.firewall import NftablesFirewall, parse_nft_elements

IP = ipaddress.ip_address("203.0.113.5")


def nft_json(elems, setname="blocked4"):
    return json.dumps({"nftables": [{"metainfo": {"version": "1.0.9"}},
                                    {"set": {"family": "inet", "name": setname, "table": "sentix", "elem": elems}}]})


class ParseTests(unittest.TestCase):
    def test_plain_addresses_prefixes_and_ranges(self):
        text = nft_json(["203.0.113.5", "203.0.113.6", {"prefix": {"addr": "2001:db8:aa:1::", "len": 64}},
                         {"prefix": {"addr": "198.51.100.9", "len": 32}},
                         {"range": ["192.0.2.7", "192.0.2.7"]},
                         {"range": ["192.0.2.10", "192.0.2.20"]}])           # a real range is not a single host: skipped
        self.assertEqual(parse_nft_elements(text),
                         {"203.0.113.5", "203.0.113.6", "2001:db8:aa:1::/64", "198.51.100.9", "192.0.2.7"})

    def test_garbage_and_odd_shapes_never_raise(self):
        for junk in ("", "not json", "[]", "{}", '{"nftables": null}', '{"nftables": [1, "x", {"set": null}]}',
                     nft_json(["not-an-ip", 5, None, {"prefix": {"addr": "x"}}, {"range": ["1.1.1.1"]}])):
            self.assertEqual(parse_nft_elements(junk), set(), junk[:30])

    def test_empty_set_has_no_elem_key(self):
        self.assertEqual(parse_nft_elements(json.dumps({"nftables": [{"set": {"name": "blocked4"}}]})), set())


class DryRunTests(unittest.TestCase):
    def test_block_and_unblock_track_state_and_emit_only_argument_lists(self):
        fw = NftablesFirewall(dry_run=True)
        fw.block(IP)
        self.assertTrue(fw.is_blocked(IP))
        self.assertEqual(fw.list_blocked(), {"203.0.113.5"})
        fw.unblock(IP)
        self.assertEqual(fw.list_blocked(), set())
        self.assertTrue(all(isinstance(c, list) and all(isinstance(a, str) for a in c) for c in fw.log))
        self.assertTrue(all(c[0] == "nft" for c in fw.log))

    def test_table_is_created_once_atomically_in_its_own_namespace(self):
        fw = NftablesFirewall(dry_run=True)
        fw.block(IP)
        fw.block(ipaddress.ip_address("203.0.113.6"))
        creates = [c for c in fw.log if c[:3] == ["nft", "-f", "-"]]
        self.assertEqual(len(creates), 1)                                    # not once per block
        self.assertIn("add table inet sentix", NftablesFirewall.SETUP)
        for line in NftablesFirewall.SETUP.splitlines():
            self.assertTrue(line.startswith("add "), line)                  # additive only: never flush or delete
            self.assertIn("sentix", line)                                    # and never outside the sentix table

    def test_ipv4_and_ipv6_go_to_their_own_sets(self):
        fw = NftablesFirewall(dry_run=True)
        fw.block(ipaddress.ip_network("2001:db8:aa:1::/64"))
        fw.block(IP)
        adds = [c for c in fw.log if "element" in c and "add" in c]
        self.assertIn("blocked6", adds[0])
        self.assertIn("2001:db8:aa:1::/64", adds[0])
        self.assertIn("blocked4", adds[1])

    def test_an_address_inside_a_blocked_network_counts_as_blocked(self):
        fw = NftablesFirewall(dry_run=True)
        fw.block(ipaddress.ip_network("2001:db8:aa:1::/64"))
        self.assertTrue(fw.is_blocked(ipaddress.ip_address("2001:db8:aa:1::ffff")))
        self.assertFalse(fw.is_blocked(ipaddress.ip_address("2001:db8:aa:2::1")))

    def test_unblocking_something_not_blocked_runs_no_delete(self):
        fw = NftablesFirewall(dry_run=True)
        fw.unblock(IP)
        self.assertFalse([c for c in fw.log if "delete" in c])

    def test_works_inside_the_healer_like_any_other_backend(self):
        import os, tempfile
        from sentix.guard import AuditLog, CommandVerifier, HmacSigner, sign_command
        from sentix.healing import Healer
        from sentix.policy import Policy
        s = HmacSigner(b"k" * 32)
        fw = NftablesFirewall(dry_run=True)
        audit = AuditLog(os.path.join(tempfile.mkdtemp(), "a.jsonl"))
        h = Healer(fw, Policy(), CommandVerifier(s), audit)
        self.assertEqual(h.handle(sign_command(s, "block_ip", "203.0.113.5", "n1")), "applied")
        self.assertEqual(h.handle(sign_command(s, "block_ip", "2001:db8:aa:1::5", "n2")), "applied")
        self.assertEqual(fw.list_blocked(), {"203.0.113.5", "2001:db8:aa:1::/64"})


if __name__ == "__main__":
    unittest.main()
