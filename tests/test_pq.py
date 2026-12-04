import json
import os
import tempfile
import unittest

try:  # the secure channel needs cryptography's native module; some environments block it
    import cryptography.hazmat.bindings._rust  # noqa: F401
except ImportError as _e:
    raise unittest.SkipTest(f"SKIPPED: cryptography's native module cannot load here ({_e})")

from sentix import channel, pqc
from sentix.capability import CapabilityChecker, mint
from sentix.channel import ChannelError, HandshakeError
from sentix.firewall import InMemoryFirewall
from sentix.guard import AuditLog, CommandVerifier, sign_command
from sentix.healing import Healer
from sentix.policy import Policy


class PrimitiveTests(unittest.TestCase):
    def test_backend_available(self):
        self.assertNotEqual(pqc.BACKEND, "none")

    def test_kem_round_trip_and_sizes(self):
        pub, sec = pqc.kem_keypair()
        ct, ss = pqc.kem_encapsulate(pub)
        self.assertEqual(pqc.kem_decapsulate(sec, ct), ss)
        self.assertEqual((len(pub), len(ct), len(ss)), (1184, 1088, 32))  # FIPS 203, ML-KEM-768

    def test_kem_wrong_key_gives_different_secret(self):
        pub, _ = pqc.kem_keypair()
        _, other_sec = pqc.kem_keypair()
        ct, ss = pqc.kem_encapsulate(pub)
        self.assertNotEqual(pqc.kem_decapsulate(other_sec, ct), ss)  # implicit rejection

    def test_dsa_sign_verify_and_sizes(self):
        s = pqc.MlDsaSigner.generate()
        sig = s.sign(b"block 1.2.3.4")
        self.assertTrue(s.verify_only().verify(b"block 1.2.3.4", sig))
        self.assertFalse(s.verify(b"block 1.2.3.5", sig))
        self.assertEqual((len(s.public_key), len(sig)), (1952, 3309))  # FIPS 204, ML-DSA-65

    def test_verify_only_cannot_sign_and_garbage_does_not_raise(self):
        s = pqc.MlDsaSigner.generate()
        with self.assertRaises(RuntimeError):
            s.verify_only().sign(b"x")
        self.assertFalse(s.verify(b"x", b"garbage"))
        self.assertFalse(pqc.MlDsaSigner(b"short").verify(b"x", b"y"))

    def test_mldsa_is_a_drop_in_signer_for_guard(self):
        orch = pqc.MlDsaSigner.generate()          # holds the secret key
        pub_only = orch.verify_only()              # the executor only needs the public key
        fw = InMemoryFirewall()
        audit = AuditLog(os.path.join(tempfile.mkdtemp(), "a.jsonl"))
        healer = Healer(fw, Policy(), CommandVerifier(pub_only), audit, capabilities=CapabilityChecker(pub_only))
        cap = mint(orch, "block_ip", "203.0.113.5", "a1")
        self.assertEqual(healer.handle(sign_command(orch, "block_ip", "203.0.113.5", "n1"), cap), "applied")
        # An attacker with their own ML-DSA key cannot forge either object.
        evil = pqc.MlDsaSigner.generate()
        bad = mint(evil, "block_ip", "203.0.113.6", "a2")
        self.assertEqual(healer.handle(sign_command(evil, "block_ip", "203.0.113.6", "n2"), bad), "rejected")
        self.assertTrue(audit.verify())


class ChannelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cid, cls.sid = pqc.MlDsaSigner.generate(), pqc.MlDsaSigner.generate()

    def handshake(self, rekey_every=1000):
        c = channel.Client(self.cid, self.sid.public_key, rekey_every)
        s = channel.Server(self.sid, self.cid.public_key, rekey_every)
        hello = c.hello()
        server_hello = s.respond(hello)
        finish, cs = c.finish(server_hello)
        return cs, s.complete(finish), hello, server_hello, finish, c, s

    def test_full_handshake_and_two_way_messages(self):
        cs, ss, *_ = self.handshake()
        self.assertEqual(ss.open(cs.seal(b"block 203.0.113.5")), b"block 203.0.113.5")
        self.assertEqual(cs.open(ss.seal(b"applied")), b"applied")

    def test_replay_is_rejected(self):
        cs, ss, *_ = self.handshake()
        rec = cs.seal(b"m1")
        ss.open(rec)
        with self.assertRaises(ChannelError):
            ss.open(rec)

    def test_reorder_and_drop_rejected(self):
        cs, ss, *_ = self.handshake()
        r0, r1 = cs.seal(b"a"), cs.seal(b"b")
        with self.assertRaises(ChannelError):
            ss.open(r1)          # skipped r0
        self.assertEqual(ss.open(r0), b"a")  # a failed open did not advance the counter
        self.assertEqual(ss.open(r1), b"b")

    def test_tampered_record_rejected(self):
        cs, ss, *_ = self.handshake()
        rec = bytearray(cs.seal(b"hello"))
        rec[-1] ^= 1
        with self.assertRaises(ChannelError):
            ss.open(bytes(rec))

    def test_reflection_rejected(self):
        cs, ss, *_ = self.handshake()
        rec = cs.seal(b"hello")
        with self.assertRaises(ChannelError):
            cs.open(rec)         # client's own record fed back to the client

    def test_cross_session_replay_rejected(self):
        cs1, ss1, *_ = self.handshake()
        _, ss2, *_ = self.handshake()
        with self.assertRaises(ChannelError):
            ss2.open(cs1.seal(b"hello"))

    def test_rekey_ratchet_keeps_both_sides_in_sync(self):
        cs, ss, *_ = self.handshake(rekey_every=3)
        for i in range(10):
            self.assertEqual(ss.open(cs.seal(f"c{i}".encode())), f"c{i}".encode())
            self.assertEqual(cs.open(ss.seal(f"s{i}".encode())), f"s{i}".encode())

    def test_downgrade_attempts_refused(self):
        c = channel.Client(self.cid, self.sid.public_key)
        s = channel.Server(self.sid, self.cid.public_key)
        hello = json.loads(c.hello())
        hello["suite"] = "X25519/AES-256-GCM/v1"   # classical-only
        with self.assertRaises(HandshakeError):
            s.respond(json.dumps(hello).encode())

    def test_missing_or_short_kem_key_refused(self):
        c = channel.Client(self.cid, self.sid.public_key)
        s = channel.Server(self.sid, self.cid.public_key)
        hello = json.loads(c.hello())
        del hello["kem_ek"]
        with self.assertRaises(HandshakeError):
            s.respond(json.dumps(hello).encode())

    def test_wrong_pinned_server_key_is_a_mitm_and_fails(self):
        mitm = pqc.MlDsaSigner.generate()
        c = channel.Client(self.cid, self.sid.public_key)          # pinned the real server
        s = channel.Server(mitm, self.cid.public_key)              # attacker answers
        with self.assertRaises(HandshakeError):
            c.finish(s.respond(c.hello()))

    def test_unknown_client_is_refused_by_server(self):
        stranger = pqc.MlDsaSigner.generate()
        c = channel.Client(stranger, self.sid.public_key)
        s = channel.Server(self.sid, self.cid.public_key)          # pinned the real client
        finish, _ = c.finish(s.respond(c.hello()))
        with self.assertRaises(HandshakeError):
            s.complete(finish)

    def test_tampered_server_hello_fails_signature(self):
        c = channel.Client(self.cid, self.sid.public_key)
        s = channel.Server(self.sid, self.cid.public_key)
        sh = json.loads(s.respond(c.hello()))
        sh["ns"] = channel._b64(os.urandom(32))
        with self.assertRaises(HandshakeError):
            c.finish(json.dumps(sh).encode())

    def test_garbage_handshake_messages_raise_handshake_error_only(self):
        c = channel.Client(self.cid, self.sid.public_key)
        s = channel.Server(self.sid, self.cid.public_key)
        for junk in (b"", b"not json", b"[]", b"{}", b'{"suite": null}'):
            with self.assertRaises(HandshakeError):
                s.respond(junk)
        c.hello()
        with self.assertRaises(HandshakeError):
            c.finish(b"{}")
        with self.assertRaises(HandshakeError):
            s.complete(b"{}")  # before respond()

    def test_handshake_cannot_be_completed_twice(self):
        c = channel.Client(self.cid, self.sid.public_key)
        s = channel.Server(self.sid, self.cid.public_key)
        finish, _ = c.finish(s.respond(c.hello()))
        s.complete(finish)
        with self.assertRaises(HandshakeError):
            s.complete(finish)

    def test_end_to_end_signed_command_over_channel(self):
        cs, ss, *_ = self.handshake()
        orch = pqc.MlDsaSigner.generate()
        cmd = sign_command(orch, "block_ip", "203.0.113.5", "n1")
        cap = mint(orch, "block_ip", "203.0.113.5", "a1")
        wire = cs.seal(json.dumps({"cmd": cmd.__dict__, "cap": cap.__dict__}).encode())
        got = json.loads(ss.open(wire))
        from sentix.capability import Capability
        from sentix.guard import Command
        fw = InMemoryFirewall()
        audit = AuditLog(os.path.join(tempfile.mkdtemp(), "a.jsonl"))
        pub = orch.verify_only()
        h = Healer(fw, Policy(), CommandVerifier(pub), audit, capabilities=CapabilityChecker(pub))
        self.assertEqual(h.handle(Command(**got["cmd"]), Capability(**got["cap"])), "applied")


if __name__ == "__main__":
    unittest.main()
