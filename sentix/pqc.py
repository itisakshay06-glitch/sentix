"""Post-quantum primitives: ML-KEM-768 key exchange (FIPS 203) and ML-DSA-65 signatures (FIPS 204).

Backends, chosen automatically in this order (override with SENTIX_PQ_BACKEND):
  liboqs       C library via liboqs-python. Not installed here; this path is UNTESTED on this machine.
  openssl      the `cryptography` package's ML-KEM / ML-DSA, implemented by OpenSSL (C). Preferred.
               Fast and, being OpenSSL's, the implementation to trust over the pure-Python one. I did not
               audit its side-channel behaviour; that is a property of OpenSSL, not of this repository.
  pure-python  kyber-py + dilithium-py. Correct against the standards' sizes and cross-checked against
               OpenSSL (see tests), but NOT constant-time and slow. Kept as an independent reference.

Secret keys are backend-specific opaque bytes (a seed for the openssl backend). Public keys,
ciphertexts, shared secrets and signatures are the standard encodings and interoperate.
True quantum key distribution needs optical hardware; this is post-quantum cryptography.
"""
from __future__ import annotations

import contextlib
import os

KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"


class _Pure:
    name = "pure-python"

    def __init__(self):
        from dilithium_py.ml_dsa import ML_DSA_65  # type: ignore
        from kyber_py.ml_kem import ML_KEM_768  # type: ignore
        self.dsa, self.kem = ML_DSA_65, ML_KEM_768

    def kem_keypair(self):
        return self.kem.keygen()

    def kem_encapsulate(self, pk):
        shared, ct = self.kem.encaps(pk)
        return ct, shared

    def kem_decapsulate(self, sk, ct):
        return self.kem.decaps(sk, ct)

    def sig_keypair(self):
        return self.dsa.keygen()

    def sign(self, sk, data):
        return self.dsa.sign(sk, data)

    def verify(self, pk, data, sig):
        return bool(self.dsa.verify(pk, data, sig))


class _Openssl:
    name = "openssl"

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
        self.kem, self.dsa = mlkem, mldsa
        mlkem.MLKEM768PrivateKey.generate()   # raises if this OpenSSL build lacks ML-KEM
        mldsa.MLDSA65PrivateKey.generate()

    def kem_keypair(self):
        sk = self.kem.MLKEM768PrivateKey.generate()
        return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()   # secret key = 64-byte seed

    def kem_encapsulate(self, pk):
        shared, ct = self.kem.MLKEM768PublicKey.from_public_bytes(pk).encapsulate()
        return ct, shared

    def kem_decapsulate(self, sk, ct):
        return self.kem.MLKEM768PrivateKey.from_seed_bytes(sk).decapsulate(ct)

    def sig_keypair(self):
        sk = self.dsa.MLDSA65PrivateKey.generate()
        return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()   # secret key = 32-byte seed

    def sign(self, sk, data):
        return self.dsa.MLDSA65PrivateKey.from_seed_bytes(sk).sign(data)

    def verify(self, pk, data, sig):
        try:
            self.dsa.MLDSA65PublicKey.from_public_bytes(pk).verify(sig, data)
            return True
        except Exception:
            return False


class _Oqs:  # pragma: no cover - liboqs is not installed in the development environment
    name = "liboqs"

    def __init__(self):
        import oqs  # type: ignore
        self.oqs = oqs

    def kem_keypair(self):
        with self.oqs.KeyEncapsulation(KEM_ALG) as k:
            return k.generate_keypair(), k.export_secret_key()

    def kem_encapsulate(self, pk):
        with self.oqs.KeyEncapsulation(KEM_ALG) as k:
            return k.encap_secret(pk)

    def kem_decapsulate(self, sk, ct):
        with self.oqs.KeyEncapsulation(KEM_ALG, sk) as k:
            return k.decap_secret(ct)

    def sig_keypair(self):
        with self.oqs.Signature(SIG_ALG) as s:
            return s.generate_keypair(), s.export_secret_key()

    def sign(self, sk, data):
        with self.oqs.Signature(SIG_ALG, sk) as s:
            return s.sign(data)

    def verify(self, pk, data, sig):
        with self.oqs.Signature(SIG_ALG) as s:
            return bool(s.verify(data, sig, pk))


_FACTORIES = {"liboqs": _Oqs, "openssl": _Openssl, "pure-python": _Pure}


def available_backends() -> list[str]:
    out = []
    for name, factory in _FACTORIES.items():
        try:
            factory()
            out.append(name)
        except Exception:
            pass
    return out


def get_backend(name: str):
    if name not in _FACTORIES:
        raise ValueError(f"unknown backend {name!r}")
    return _FACTORIES[name]()


def _pick():
    forced = os.environ.get("SENTIX_PQ_BACKEND")
    order = [forced] if forced else ["liboqs", "openssl", "pure-python"]
    for name in order:
        try:
            return _FACTORIES[name]()
        except Exception:
            continue
    return None


_ACTIVE = _pick()
BACKEND = _ACTIVE.name if _ACTIVE else "none"


@contextlib.contextmanager
def use_backend(name: str):
    """Temporarily switch the module-level backend (tests, benchmarks)."""
    global _ACTIVE, BACKEND
    previous = _ACTIVE
    _ACTIVE = get_backend(name)
    BACKEND = _ACTIVE.name
    try:
        yield
    finally:
        _ACTIVE = previous
        BACKEND = previous.name if previous else "none"


def _b():
    if _ACTIVE is None:
        raise RuntimeError("no PQ backend available (pip install cryptography>=45 or kyber-py dilithium-py)")
    return _ACTIVE


def kem_keypair() -> tuple[bytes, bytes]:
    """Returns (public_key, secret_key)."""
    return _b().kem_keypair()


def kem_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Returns (ciphertext, shared_secret)."""
    return _b().kem_encapsulate(public_key)


def kem_decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    return _b().kem_decapsulate(secret_key, ciphertext)


def sig_keypair() -> tuple[bytes, bytes]:
    """Returns (public_key, secret_key)."""
    return _b().sig_keypair()


class MlDsaSigner:
    """Drop-in for guard.Signer. Give it only the public key to get a verify-only signer."""

    def __init__(self, public_key: bytes, secret_key: bytes | None = None) -> None:
        self.public_key, self._secret = public_key, secret_key

    @classmethod
    def generate(cls) -> "MlDsaSigner":
        pub, sec = sig_keypair()
        return cls(pub, sec)

    def verify_only(self) -> "MlDsaSigner":
        return MlDsaSigner(self.public_key)

    def sign(self, data: bytes) -> bytes:
        if self._secret is None:
            raise RuntimeError("verify-only signer")
        return _b().sign(self._secret, data)

    def verify(self, data: bytes, sig: bytes) -> bool:
        try:
            return bool(_b().verify(self.public_key, data, sig))
        except Exception:  # malformed key/signature must never raise out of a verifier
            return False
