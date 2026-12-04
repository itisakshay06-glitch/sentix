import unittest

try:
    import cryptography.hazmat.bindings._rust  # noqa: F401
except ImportError as _e:
    raise unittest.SkipTest(f"SKIPPED: cryptography's native module cannot load here ({_e})")

from sentix.bench import pq_bench


class PqBenchSmokeTest(unittest.TestCase):
    def test_report_has_exact_standard_sizes(self):
        r = pq_bench.run()
        self.assertEqual(r["key_agreement"]["ML-KEM-768"]["public_key_bytes"], 1184)
        self.assertEqual(r["signatures"]["ML-DSA-65"]["signature_bytes"], 3309)
        self.assertGreater(r["handshake"]["size_ratio"], 10)
        self.assertGreater(r["handshake"]["hybrid_pq_raw_bytes"], r["handshake"]["classical_equivalent_raw_bytes"])


if __name__ == "__main__":
    unittest.main()
