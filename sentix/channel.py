"""Hybrid post-quantum secure channel between the orchestrator (client) and the executor (server).

Handshake (mutual authentication, both identities are pinned ML-DSA public keys):
  C -> S  ClientHello  {suite, X25519 pub, ML-KEM-768 ek, nonce}
  S -> C  ServerHello  {suite, X25519 pub, ML-KEM ciphertext, nonce, ML-DSA sig over transcript}
  C -> S  ClientFinish {ML-DSA sig over transcript}
Keys = HKDF-SHA256(X25519 shared || ML-KEM shared, salt=transcript hash). An attacker must break
BOTH X25519 and ML-KEM to read traffic ("hybrid"), so a future quantum computer alone is not enough.
Records: AES-256-GCM, strictly increasing sequence numbers (replay/reorder rejected), separate keys
per direction (reflection rejected), and a one-way key ratchet every `rekey_every` messages.
Downgrade: the suite string is part of the signed transcript and anything but the single supported
suite is refused. There is deliberately no classical-only mode.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import pqc

SUITE = "X25519+ML-KEM-768/ML-DSA-65/AES-256-GCM/v1"
KEM_EK_LEN, KEM_CT_LEN, X_LEN, NONCE_LEN = 1184, 1088, 32, 32


class HandshakeError(Exception):
    pass


class ChannelError(Exception):
    pass


def _b64(x: bytes) -> str:
    return base64.b64encode(x).decode()


def _unb64(s, expect_len: int | None = None) -> bytes:
    try:
        raw = base64.b64decode(s, validate=True)
    except Exception as e:
        raise HandshakeError("bad encoding") from e
    if expect_len is not None and len(raw) != expect_len:
        raise HandshakeError("bad field length")
    return raw


def _parse(blob: bytes) -> dict:
    try:
        obj = json.loads(blob)
    except Exception as e:
        raise HandshakeError("not json") from e
    if not isinstance(obj, dict):
        raise HandshakeError("not an object")
    return obj


def _x_raw(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def _transcript(hello: bytes, y: bytes, ct: bytes, ns: bytes) -> bytes:
    h = hashlib.sha256()
    for part in (SUITE.encode(), hello, y, ct, ns):
        h.update(len(part).to_bytes(4, "big"))
        h.update(part)
    return h.digest()


def _derive(dh: bytes, kem_ss: bytes, th: bytes) -> tuple[bytes, bytes]:
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=th, info=SUITE.encode()).derive(dh + kem_ss)
    return okm[:32], okm[32:]  # client->server key, server->client key


def _ratchet(key: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"sentix-rekey").derive(key)


class SecureSession:
    def __init__(self, send_key: bytes, recv_key: bytes, role: bytes, peer: bytes,
                 rekey_every: int = 1000) -> None:
        self._send_key, self._recv_key = send_key, recv_key
        self._role, self._peer = role, peer          # b"C"/b"S": bound into each record's AAD
        self._send_seq = self._recv_seq = 0
        self.rekey_every = rekey_every

    @staticmethod
    def _nonce(seq: int) -> bytes:
        return b"\x00\x00\x00\x00" + seq.to_bytes(8, "big")

    def seal(self, plaintext: bytes) -> bytes:
        seq = self._send_seq
        aad = self._role + seq.to_bytes(8, "big")
        ct = AESGCM(self._send_key).encrypt(self._nonce(seq), plaintext, aad)
        self._send_seq += 1
        if self._send_seq % self.rekey_every == 0:
            self._send_key = _ratchet(self._send_key)
        return seq.to_bytes(8, "big") + ct

    def open(self, message: bytes) -> bytes:
        if len(message) < 8 + 16:
            raise ChannelError("short record")
        seq = int.from_bytes(message[:8], "big")
        if seq != self._recv_seq:
            raise ChannelError("replayed, dropped or reordered record")
        aad = self._peer + seq.to_bytes(8, "big")
        try:
            pt = AESGCM(self._recv_key).decrypt(self._nonce(seq), message[8:], aad)
        except InvalidTag as e:
            raise ChannelError("authentication failed") from e
        self._recv_seq += 1   # advance only after a record verified
        if self._recv_seq % self.rekey_every == 0:
            self._recv_key = _ratchet(self._recv_key)
        return pt


class Client:
    def __init__(self, identity: pqc.MlDsaSigner, server_public_key: bytes, rekey_every: int = 1000) -> None:
        self.identity, self.server_pk, self.rekey_every = identity, server_public_key, rekey_every
        self._x = X25519PrivateKey.generate()
        self._kem_ek, self._kem_dk = pqc.kem_keypair()
        self._hello: bytes | None = None

    def hello(self) -> bytes:
        self._hello = json.dumps({"suite": SUITE, "x": _b64(_x_raw(self._x.public_key())),
                                  "kem_ek": _b64(self._kem_ek), "nc": _b64(os.urandom(NONCE_LEN))}).encode()
        return self._hello

    def finish(self, server_hello: bytes) -> tuple[bytes, SecureSession]:
        if self._hello is None:
            raise HandshakeError("hello() not called")
        m = _parse(server_hello)
        if m.get("suite") != SUITE:
            raise HandshakeError("suite mismatch (downgrade refused)")
        y, ct = _unb64(m.get("y"), X_LEN), _unb64(m.get("ct"), KEM_CT_LEN)
        ns, sig = _unb64(m.get("ns"), NONCE_LEN), _unb64(m.get("sig"))
        th = _transcript(self._hello, y, ct, ns)
        if not pqc.MlDsaSigner(self.server_pk).verify(th + b"server", sig):
            raise HandshakeError("server signature invalid")
        try:
            dh = self._x.exchange(X25519PublicKey.from_public_bytes(y))
            kem_ss = pqc.kem_decapsulate(self._kem_dk, ct)
        except Exception as e:
            raise HandshakeError("key agreement failed") from e
        c2s, s2c = _derive(dh, kem_ss, th)
        finish = json.dumps({"sig": _b64(self.identity.sign(th + b"client"))}).encode()
        return finish, SecureSession(c2s, s2c, b"C", b"S", self.rekey_every)


class Server:
    def __init__(self, identity: pqc.MlDsaSigner, client_public_key: bytes, rekey_every: int = 1000) -> None:
        self.identity, self.client_pk, self.rekey_every = identity, client_public_key, rekey_every
        self._th: bytes | None = None
        self._keys: tuple[bytes, bytes] | None = None

    def respond(self, hello: bytes) -> bytes:
        m = _parse(hello)
        if m.get("suite") != SUITE:
            raise HandshakeError("suite mismatch (downgrade refused)")
        x = _unb64(m.get("x"), X_LEN)
        ek = _unb64(m.get("kem_ek"), KEM_EK_LEN)
        _unb64(m.get("nc"), NONCE_LEN)
        try:
            ct, kem_ss = pqc.kem_encapsulate(ek)
            y_priv = X25519PrivateKey.generate()
            dh = y_priv.exchange(X25519PublicKey.from_public_bytes(x))
        except Exception as e:
            raise HandshakeError("key agreement failed") from e
        y, ns = _x_raw(y_priv.public_key()), os.urandom(NONCE_LEN)
        self._th = _transcript(hello, y, ct, ns)
        self._keys = _derive(dh, kem_ss, self._th)
        sig = self.identity.sign(self._th + b"server")
        return json.dumps({"suite": SUITE, "y": _b64(y), "ct": _b64(ct), "ns": _b64(ns),
                           "sig": _b64(sig)}).encode()

    def complete(self, client_finish: bytes) -> SecureSession:
        if self._th is None or self._keys is None:
            raise HandshakeError("respond() not called")
        sig = _unb64(_parse(client_finish).get("sig"))
        if not pqc.MlDsaSigner(self.client_pk).verify(self._th + b"client", sig):
            raise HandshakeError("client signature invalid")
        c2s, s2c = self._keys
        self._th = self._keys = None  # one handshake, one session
        return SecureSession(s2c, c2s, b"S", b"C", self.rekey_every)
