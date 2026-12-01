"""Append-only transparency log: a Merkle tree with inclusion and consistency proofs (RFC 6962 / 9162).

What it adds over the hash-chained audit log: an outside WITNESS who stores only a signed tree head
(size + root, ~100 bytes) can later check, with a logarithmic-size proof, that
  * a specific entry is in the log (inclusion), and
  * the log is an append-only extension of what it showed before (consistency).
So the host cannot quietly drop, reorder or rewrite history once a head has been published off-host.

This is a well-known construction (Certificate Transparency, Sigstore Rekor); the contribution here is
applying it to an agent's action log and testing it exhaustively, not inventing it.
Leaf and node hashes use distinct prefixes (0x00 / 0x01) so a leaf can never be passed off as a node.
"""
from __future__ import annotations

import hashlib
import json

from .guard import Signer

_STH_DOMAIN = b"sentix-sth-v1\n"


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(hashes: list[bytes]) -> bytes:
    n = len(hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashes[0]
    k = _split(n)
    return node_hash(mth(hashes[:k]), mth(hashes[k:]))


def inclusion_proof(hashes: list[bytes], index: int) -> list[bytes]:
    n = len(hashes)
    if not (0 <= index < n):
        raise IndexError("leaf index out of range")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_proof(hashes[:k], index) + [mth(hashes[k:])]
    return inclusion_proof(hashes[k:], index - k) + [mth(hashes[:k])]


def verify_inclusion(leaf: bytes, index: int, size: int, proof: list[bytes], root: bytes) -> bool:
    if not (0 <= index < size):
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def consistency_proof(hashes: list[bytes], old_size: int) -> list[bytes]:
    n = len(hashes)
    if not (0 < old_size <= n):
        raise ValueError("old_size must be in 1..size")
    if old_size == n:
        return []

    def sub(m: int, d: list[bytes], complete: bool) -> list[bytes]:
        if m == len(d):
            return [] if complete else [mth(d)]
        k = _split(len(d))
        if m <= k:
            return sub(m, d[:k], complete) + [mth(d[k:])]
        return sub(m - k, d[k:], False) + [mth(d[:k])]

    return sub(old_size, hashes, True)


def verify_consistency(old_size: int, new_size: int, old_root: bytes, new_root: bytes,
                       proof: list[bytes]) -> bool:
    if not (0 < old_size <= new_size):
        return False
    if old_size == new_size:
        return not proof and old_root == new_root
    path = list(proof)
    if old_size & (old_size - 1) == 0:       # old tree is a perfect subtree: its root starts the path
        path.insert(0, old_root)
    if not path:
        return False
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


def _sth_payload(size: int, root: bytes) -> bytes:
    return _STH_DOMAIN + json.dumps({"size": size, "root": root.hex()}, sort_keys=True,
                                    separators=(",", ":")).encode()


class TransparencyLog:
    def __init__(self) -> None:
        self._leaves: list[bytes] = []

    def __len__(self) -> int:
        return len(self._leaves)

    def append(self, entry: bytes) -> int:
        self._leaves.append(leaf_hash(entry))
        return len(self._leaves) - 1

    def root(self, size: int | None = None) -> bytes:
        return mth(self._leaves[: len(self._leaves) if size is None else size])

    def signed_tree_head(self, signer: Signer) -> dict:
        size, root = len(self._leaves), self.root()
        return {"size": size, "root": root.hex(), "sig": signer.sign(_sth_payload(size, root)).hex()}

    def inclusion(self, index: int, size: int | None = None) -> list[bytes]:
        return inclusion_proof(self._leaves[: len(self._leaves) if size is None else size], index)

    def consistency(self, old_size: int) -> list[bytes]:
        return consistency_proof(self._leaves, old_size)


def verify_sth(sth: dict, signer: Signer) -> bool:
    try:
        return signer.verify(_sth_payload(int(sth["size"]), bytes.fromhex(sth["root"])),
                             bytes.fromhex(sth["sig"]))
    except (KeyError, ValueError, TypeError):
        return False


class Witness:
    """The off-host observer. It remembers only the latest verified tree head and refuses any new head
    that is not a provable append-only extension of it."""

    def __init__(self, signer: Signer) -> None:
        self.signer = signer
        self.size = 0
        self.root = b""

    def accept(self, sth: dict, proof: list[bytes]) -> bool:
        if not verify_sth(sth, self.signer):
            return False
        size, root = int(sth["size"]), bytes.fromhex(sth["root"])
        if self.size == 0:
            self.size, self.root = size, root
            return size > 0
        if size < self.size:
            return False                         # the log shrank: truncation
        if not verify_consistency(self.size, size, self.root, root, proof):
            return False                         # history was rewritten or forked
        self.size, self.root = size, root
        return True
