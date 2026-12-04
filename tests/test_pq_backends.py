"""Cross-check the independent PQ implementations against each other.

The pure-Python and OpenSSL backends were written by different people in different languages. If a
ciphertext or signature produced by one is accepted by the other, both agree with the standard
encodings, which is much stronger evidence than either one passing its own round trip."""
import unittest

try:  # some environments (e.g. Windows App Control under a service account) block the native module
    import cryptography.hazmat.bindings._rust  # noqa: F401
except ImportError as _e:
    raise unittest.SkipTest(f"SKIPPED: cryptography's native module cannot load here ({_e})")

from sentix import channel, pqc

BACKENDS = pqc.available_backends()


class BackendAvailabilityTests(unittest.TestCase):
    def test_a_c_backend_is_preferred_when_present(self):
        if "openssl" in BACKENDS:
            self.assertEqual(pqc.BACKEND, "openssl")

    def test_at_least_one_backend(self):
        self.assertTrue(BACKENDS)


@unittest.skipUnless({"openssl", "pure-python"} <= set(BACKENDS), "needs both backends")
class CrossBackendTests(unittest.TestCase):
    def setUp(self):
        self.o, self.p = pqc.get_backend("openssl"), pqc.get_backend("pure-python")

    def test_kem_openssl_encapsulates_to_a_pure_python_key(self):
        pk, sk = self.p.kem_keypair()
        ct, ss = self.o.kem_encapsulate(pk)
        self.assertEqual(self.p.kem_decapsulate(sk, ct), ss)

    def test_kem_pure_python_encapsulates_to_an_openssl_key(self):
        pk, sk = self.o.kem_keypair()
        ct, ss = self.p.kem_encapsulate(pk)
        self.assertEqual(self.o.kem_decapsulate(sk, ct), ss)

    def test_dsa_openssl_signature_verifies_in_pure_python(self):
        pk, sk = self.o.sig_keypair()
        self.assertTrue(self.p.verify(pk, b"block 203.0.113.5", self.o.sign(sk, b"block 203.0.113.5")))

    def test_dsa_pure_python_signature_verifies_in_openssl(self):
        pk, sk = self.p.sig_keypair()
        self.assertTrue(self.o.verify(pk, b"block 203.0.113.5", self.p.sign(sk, b"block 203.0.113.5")))

    def test_a_wrong_message_fails_in_both_directions(self):
        pk, sk = self.o.sig_keypair()
        sig = self.o.sign(sk, b"a")
        self.assertFalse(self.p.verify(pk, b"b", sig))
        self.assertFalse(self.o.verify(pk, b"b", sig))

    def test_standard_sizes_agree(self):
        for b in (self.o, self.p):
            pk, _ = b.kem_keypair()
            ct, ss = b.kem_encapsulate(pk)
            self.assertEqual((len(pk), len(ct), len(ss)), (1184, 1088, 32))
            spk, ssk = b.sig_keypair()
            self.assertEqual((len(spk), len(b.sign(ssk, b"m"))), (1952, 3309))


class EveryBackendWorksEndToEnd(unittest.TestCase):
    def test_full_channel_handshake_on_each_backend(self):
        for name in BACKENDS:
            with pqc.use_backend(name):
                cid, sid = pqc.MlDsaSigner.generate(), pqc.MlDsaSigner.generate()
                c, s = channel.Client(cid, sid.public_key), channel.Server(sid, cid.public_key)
                fin, cs = c.finish(s.respond(c.hello()))
                ss = s.complete(fin)
                self.assertEqual(ss.open(cs.seal(b"block 203.0.113.5")), b"block 203.0.113.5", name)

    def test_malformed_keys_never_raise_from_a_verifier(self):
        for name in BACKENDS:
            with pqc.use_backend(name):
                self.assertFalse(pqc.MlDsaSigner(b"short").verify(b"x", b"y"), name)
                self.assertFalse(pqc.MlDsaSigner(b"\x00" * 1952).verify(b"x", b"\x00" * 3309), name)

    def test_use_backend_restores_the_previous_one(self):
        before = pqc.BACKEND
        with pqc.use_backend("pure-python"):
            self.assertEqual(pqc.BACKEND, "pure-python")
        self.assertEqual(pqc.BACKEND, before)


if __name__ == "__main__":
    unittest.main()
