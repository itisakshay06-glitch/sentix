import hashlib
import unittest

from sentix.guard import HmacSigner
from sentix.translog import (TransparencyLog, Witness, consistency_proof, inclusion_proof, leaf_hash, mth,
                            node_hash, verify_consistency, verify_inclusion, verify_sth)

SIGNER = HmacSigner(b"log-key-log-key-log-key-log-key!!")


def leaves(n):
    return [leaf_hash(f"entry-{i}".encode()) for i in range(n)]


class MerkleTests(unittest.TestCase):
    def test_known_structure_for_three_leaves(self):
        a, b, c = leaves(3)
        self.assertEqual(mth([a, b, c]), node_hash(node_hash(a, b), c))

    def test_leaf_and_node_hashes_are_domain_separated(self):
        self.assertNotEqual(leaf_hash(b"x" * 64), node_hash(b"x" * 32, b"x" * 32))

    def test_every_inclusion_proof_verifies_up_to_64_leaves(self):
        for n in range(1, 65):
            ls = leaves(n)
            root = mth(ls)
            for i in range(n):
                self.assertTrue(verify_inclusion(ls[i], i, n, inclusion_proof(ls, i), root), (n, i))

    def test_every_consistency_proof_verifies_up_to_48_leaves(self):
        for n in range(1, 49):
            ls = leaves(n)
            new_root = mth(ls)
            for m in range(1, n + 1):
                self.assertTrue(verify_consistency(m, n, mth(ls[:m]), new_root, consistency_proof(ls, m)), (m, n))

    def test_proof_sizes_are_logarithmic(self):
        ls = leaves(1000)
        self.assertLessEqual(len(inclusion_proof(ls, 500)), 10)
        self.assertLessEqual(len(consistency_proof(ls, 300)), 20)

    def test_wrong_leaf_index_or_root_fails(self):
        ls = leaves(13)
        root, proof = mth(ls), inclusion_proof(ls, 5)
        self.assertFalse(verify_inclusion(ls[6], 5, 13, proof, root))
        self.assertFalse(verify_inclusion(ls[5], 4, 13, proof, root))
        self.assertFalse(verify_inclusion(ls[5], 5, 13, proof, hashlib.sha256(b"x").digest()))
        self.assertFalse(verify_inclusion(ls[5], 13, 13, proof, root))

    def test_any_flipped_proof_bit_fails(self):
        ls = leaves(21)
        root, proof = mth(ls), inclusion_proof(ls, 9)
        for j in range(len(proof)):
            bad = list(proof)
            bad[j] = bytes([bad[j][0] ^ 1]) + bad[j][1:]
            self.assertFalse(verify_inclusion(ls[9], 9, 21, bad, root))
        cp = consistency_proof(ls, 7)
        for j in range(len(cp)):
            bad = list(cp)
            bad[j] = bytes([bad[j][0] ^ 1]) + bad[j][1:]
            self.assertFalse(verify_consistency(7, 21, mth(ls[:7]), root, bad))

    def test_rewritten_history_is_not_consistent(self):
        ls = leaves(20)
        forged = list(ls)
        forged[3] = leaf_hash(b"rewritten")
        self.assertFalse(verify_consistency(10, 20, mth(ls[:10]), mth(forged), consistency_proof(forged, 10)))


class WitnessTests(unittest.TestCase):
    def grow(self, log, k):
        for _ in range(k):
            log.append(f"event-{len(log)}".encode())

    def test_honest_log_is_always_accepted(self):
        log, w = TransparencyLog(), Witness(SIGNER)
        for step in (3, 5, 1, 20):
            old = len(log)
            self.grow(log, step)
            self.assertTrue(w.accept(log.signed_tree_head(SIGNER), log.consistency(old) if old else []))

    def test_truncation_is_detected(self):
        log, w = TransparencyLog(), Witness(SIGNER)
        self.grow(log, 10)
        w.accept(log.signed_tree_head(SIGNER), [])
        short = TransparencyLog()
        for i in range(6):
            short.append(f"event-{i}".encode())          # same history, but cut off
        self.assertFalse(w.accept(short.signed_tree_head(SIGNER), []))

    def test_rewriting_history_is_detected_even_when_the_log_grows(self):
        log, w = TransparencyLog(), Witness(SIGNER)
        self.grow(log, 8)
        w.accept(log.signed_tree_head(SIGNER), [])
        evil = TransparencyLog()
        for i in range(12):
            evil.append(b"tampered" if i == 2 else f"event-{i}".encode())
        self.assertFalse(w.accept(evil.signed_tree_head(SIGNER), evil.consistency(8)))

    def test_forged_tree_head_is_rejected(self):
        log = TransparencyLog()
        self.grow(log, 4)
        sth = log.signed_tree_head(HmacSigner(b"x" * 32))
        self.assertFalse(verify_sth(sth, SIGNER))
        self.assertFalse(Witness(SIGNER).accept(sth, []))

    def test_witness_state_does_not_advance_on_failure(self):
        log, w = TransparencyLog(), Witness(SIGNER)
        self.grow(log, 5)
        w.accept(log.signed_tree_head(SIGNER), [])
        before = (w.size, w.root)
        self.grow(log, 5)
        self.assertFalse(w.accept(log.signed_tree_head(SIGNER), []))   # missing proof
        self.assertEqual((w.size, w.root), before)

    def test_inclusion_against_a_published_head(self):
        log = TransparencyLog()
        self.grow(log, 11)
        sth = log.signed_tree_head(SIGNER)
        self.assertTrue(verify_inclusion(leaf_hash(b"event-4"), 4, sth["size"], log.inclusion(4),
                                         bytes.fromhex(sth["root"])))


if __name__ == "__main__":
    unittest.main()
