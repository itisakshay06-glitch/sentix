import json
import os
import tempfile
import unittest

from sentix import config, keys, pqc
from sentix.config import ConfigError, Signing, from_dict


def tmp():
    return tempfile.mkdtemp()


class ConfigTests(unittest.TestCase):
    def test_defaults_are_the_safe_ones(self):
        c = from_dict({})
        self.assertEqual((c.firewall.backend, c.firewall.dry_run), ("memory", True))
        self.assertTrue(c.guard.taint)
        self.assertEqual(c.guard.judge, "severity")
        self.assertEqual(c.agent.kind, "none")
        self.assertFalse(c.service.drift_repair)             # repairing a live firewall must be opted into
        self.assertEqual(c.service.metrics_port, 0)

    def test_misspelled_keys_are_errors_not_silently_ignored(self):
        with self.assertRaises(ConfigError) as cm:
            from_dict({"policy": {"protected_ranges": ["10.0.0.0/8"]}})   # typo for "protected"
        self.assertIn("protected_ranges", str(cm.exception))
        with self.assertRaises(ConfigError):
            from_dict({"polcy": {}})                                      # typo in a section name

    def test_wrong_types_are_rejected(self):
        for bad in ({"firewall": {"dry_run": "false"}},               # a string is not a boolean
                    {"policy": {"max_blocks_per_hour": 2.5}},
                    {"policy": {"max_blocks_per_hour": True}},
                    {"policy": {"protected": "10.0.0.0/8"}},
                    {"service": {"poll_seconds": "5"}}):
            with self.assertRaises(ConfigError, msg=str(bad)):
                from_dict(bad)

    def test_dangerous_values_are_rejected(self):
        for bad in ({"policy": {"protected": ["not-a-network"]}},
                    {"policy": {"default_block_ttl_s": 0}},
                    {"policy": {"default_block_ttl_s": 10 ** 7}},     # effectively permanent
                    {"policy": {"reserved_fraction": 1.0}},
                    {"policy": {"max_blocks_per_hour": 0}},
                    {"policy": {"spoofable_block_ttl_s": 99999}},
                    {"signing": {"algorithm": "rot13"}},
                    {"firewall": {"backend": "pf"}},
                    {"guard": {"judge": "llm"}},                      # llm judge needs an ollama agent
                    {"service": {"metrics_port": 70000}},
                    {"service": {"alert_batch": 0}}):
            with self.assertRaises(ConfigError, msg=str(bad)):
                from_dict(bad)

    def test_backend_must_match_the_os(self):
        other = "nftables" if os.name == "nt" else "windows"
        with self.assertRaises(ConfigError):
            from_dict({"firewall": {"backend": other}})

    def test_toml_and_json_load_and_relative_paths_resolve_to_the_config_folder(self):
        d = tmp()
        toml = os.path.join(d, "s.toml")
        with open(toml, "w", encoding="utf-8") as f:
            f.write('[paths]\nstate_dir = "st"\nalerts_db = "a.db"\n[policy]\nmax_blocks_per_hour = 7\n')
        c = config.load(toml)
        self.assertEqual(c.policy.max_blocks_per_hour, 7)
        self.assertEqual(c.paths.state_dir, os.path.join(d, "st"))
        self.assertEqual(c.paths.alerts_db, os.path.join(d, "a.db"))
        js = os.path.join(d, "s.json")
        with open(js, "w", encoding="utf-8") as f:
            json.dump({"policy": {"max_blocks_per_hour": 9}}, f)
        self.assertEqual(config.load(js).policy.max_blocks_per_hour, 9)

    def test_a_byte_order_mark_from_windows_editors_is_accepted(self):
        d = tmp()
        for name, body in (("bom.toml", '[policy]\nmax_blocks_per_hour = 11\n'),
                           ("bom.json", '{"policy": {"max_blocks_per_hour": 11}}')):
            p = os.path.join(d, name)
            with open(p, "wb") as f:
                f.write(b"\xef\xbb\xbf" + body.encode("utf-8"))        # what PowerShell/Notepad write
            self.assertEqual(config.load(p).policy.max_blocks_per_hour, 11, name)

    def test_unreadable_or_invalid_files_raise_config_error(self):
        d = tmp()
        with self.assertRaises(ConfigError):
            config.load(os.path.join(d, "missing.toml"))
        bad = os.path.join(d, "bad.toml")
        with open(bad, "w") as f:
            f.write("this is = = not toml")
        with self.assertRaises(ConfigError):
            config.load(bad)

    def test_two_loads_do_not_share_mutable_defaults(self):
        a, b = from_dict({}), from_dict({})
        a.policy.protected.append("10.9.0.0/16")
        self.assertNotIn("10.9.0.0/16", b.policy.protected)


class KeyTests(unittest.TestCase):
    def test_mldsa_keys_round_trip_and_the_verifier_cannot_sign(self):
        d = tmp()
        s, p = os.path.join(d, "o.key"), os.path.join(d, "o.pub")
        info = keys.keygen(s, p, "ml-dsa-65")
        self.assertNotIn("secret_hex", json.dumps(info))             # keygen reports paths, never secrets
        signer, verifier = keys.load_signers(Signing("ml-dsa-65", s, p))
        sig = signer.sign(b"block 203.0.113.5")
        self.assertTrue(verifier.verify(b"block 203.0.113.5", sig))
        self.assertFalse(verifier.verify(b"block 203.0.113.6", sig))
        with self.assertRaises(RuntimeError):
            verifier.sign(b"x")

    def test_hmac_keys_work(self):
        d = tmp()
        s = os.path.join(d, "h.key")
        keys.keygen(s, os.path.join(d, "unused.pub"), "hmac-sha256")
        signer, verifier = keys.load_signers(Signing("hmac-sha256", s, ""))
        self.assertTrue(verifier.verify(b"m", signer.sign(b"m")))

    def test_keygen_never_overwrites_an_existing_key(self):
        d = tmp()
        s, p = os.path.join(d, "o.key"), os.path.join(d, "o.pub")
        keys.keygen(s, p)
        before = open(s, encoding="utf-8").read()
        with self.assertRaises(FileExistsError):
            keys.keygen(s, p)
        self.assertEqual(open(s, encoding="utf-8").read(), before)

    def test_mismatched_key_pair_is_detected(self):
        d = tmp()
        a_s, a_p = os.path.join(d, "a.key"), os.path.join(d, "a.pub")
        b_s, b_p = os.path.join(d, "b.key"), os.path.join(d, "b.pub")
        keys.keygen(a_s, a_p)
        keys.keygen(b_s, b_p)
        with self.assertRaises(ConfigError):
            keys.load_signers(Signing("ml-dsa-65", a_s, b_p))        # A's secret with B's public key

    def test_wrong_algorithm_and_missing_and_corrupt_files(self):
        d = tmp()
        s, p = os.path.join(d, "o.key"), os.path.join(d, "o.pub")
        keys.keygen(s, p)
        with self.assertRaises(ConfigError):
            keys.load_signers(Signing("hmac-sha256", s, p))          # file says ml-dsa
        with self.assertRaises(ConfigError):
            keys.load_signers(Signing("ml-dsa-65", os.path.join(d, "nope.key"), p))
        with open(s, "w") as f:
            f.write("{not json")
        with self.assertRaises(ConfigError) as cm:
            keys.load_signers(Signing("ml-dsa-65", s, p))
        self.assertNotIn("not json", str(cm.exception))              # error text never echoes file contents

    def test_a_key_made_by_another_backend_is_refused_with_a_clear_message(self):
        d = tmp()
        s, p = os.path.join(d, "o.key"), os.path.join(d, "o.pub")
        keys.keygen(s, p)
        data = json.load(open(s, encoding="utf-8"))
        data["backend"] = "some-other-backend"
        with open(s, "w", encoding="utf-8") as f:
            json.dump(data, f)
        with self.assertRaises(ConfigError) as cm:
            keys.load_signers(Signing("ml-dsa-65", s, p))
        self.assertIn("backend", str(cm.exception))

    def test_secret_file_is_created_with_owner_only_mode_where_supported(self):
        d = tmp()
        s = os.path.join(d, "o.key")
        keys.keygen(s, os.path.join(d, "o.pub"))
        if os.name != "nt":
            self.assertEqual(os.stat(s).st_mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
