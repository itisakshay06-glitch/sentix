"""Post-quantum primitives: ML-KEM-768 key exchange (FIPS 203) and ML-DSA-65 signatures (FIPS 204).

Backends, chosen automatically:
  liboqs       C library via liboqs-python. Fast, the one to use in production.
               (Not installed here; the code path is untested on this machine.)
  pure-python  kyber-py + dilithium-py. Correct against the standards' sizes and round trips,
               but NOT constant-time and slow. Fine for a prototype and tests, not for
               protecting real secrets against side-channel attackers.

True quantum key distribution needs optical hardware; this is post-quantum cryptography.
"""
from __future__ import annotations

KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"

try:  # prefer the C implementation when it is present
    import oqs  # type: ignore
    BACKEND = "liboqs"
except Exception:
    oqs = None
    try:
        from dilithium_py.ml_dsa import ML_DSA_65 as _DSA  # type: ignore
        from kyber_py.ml_kem import ML_KEM_768 as _KEM  # type: ignore
        BACKEND = "pure-python"
    except Exception:  # pragma: no cover
        _DSA = _KEM = None
        BACKEND = "none"


def _require() -> None:
    if BACKEND == "none":
        raise RuntimeError("no PQ backend: pip install kyber-py dilithium-py (or liboqs-python)")


def kem_keypair() -> tuple[bytes, bytes]:
    """Returns (public_key, secret_key)."""
    _require()
    if BACKEND == "liboqs":
        with oqs.KeyEncapsulation(KEM_ALG) as kem:
            return kem.generate_keypair(), kem.export_secret_key()
    return _KEM.keygen()


def kem_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Returns (ciphertext, shared_secret)."""
    _require()
    if BACKEND == "liboqs":
        with oqs.KeyEncapsulation(KEM_ALG) as kem:
            return kem.encap_secret(public_key)
    shared, ct = _KEM.encaps(public_key)
    return ct, shared


def kem_decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    _require()
    if BACKEND == "liboqs":
        with oqs.KeyEncapsulation(KEM_ALG, secret_key) as kem:
            return kem.decap_secret(ciphertext)
    return _KEM.decaps(secret_key, ciphertext)


def sig_keypair() -> tuple[bytes, bytes]:
    """Returns (public_key, secret_key)."""
    _require()
    if BACKEND == "liboqs":
        with oqs.Signature(SIG_ALG) as s:
            return s.generate_keypair(), s.export_secret_key()
    return _DSA.keygen()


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
        _require()
        if self._secret is None:
            raise RuntimeError("verify-only signer")
        if BACKEND == "liboqs":
            with oqs.Signature(SIG_ALG, self._secret) as s:
                return s.sign(data)
        return _DSA.sign(self._secret, data)

    def verify(self, data: bytes, sig: bytes) -> bool:
        _require()
        try:
            if BACKEND == "liboqs":
                with oqs.Signature(SIG_ALG) as s:
                    return bool(s.verify(data, sig, self.public_key))
            return bool(_DSA.verify(self.public_key, data, sig))
        except Exception:  # malformed key/signature must never raise out of a verifier
            return False
