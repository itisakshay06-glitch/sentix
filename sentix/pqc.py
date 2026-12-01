"""Post-quantum primitives via liboqs-python (ML-KEM-768 key exchange, ML-DSA-65 signatures).

True quantum key distribution needs dedicated optical hardware; post-quantum
cryptography is the practical software equivalent and runs on a laptop.
Install: pip install liboqs-python  (needs the liboqs shared library).
"""
from __future__ import annotations

KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"


def _oqs():
    try:
        import oqs  # type: ignore
    except Exception as e:  # ImportError or missing native library
        raise RuntimeError("liboqs-python is not available; see sentix/pqc.py docstring") from e
    return oqs


def kem_keypair() -> tuple[bytes, bytes]:
    """Returns (public_key, secret_key)."""
    with _oqs().KeyEncapsulation(KEM_ALG) as kem:
        pub = kem.generate_keypair()
        return pub, kem.export_secret_key()


def kem_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Returns (ciphertext, shared_secret)."""
    with _oqs().KeyEncapsulation(KEM_ALG) as kem:
        return kem.encap_secret(public_key)


def kem_decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    with _oqs().KeyEncapsulation(KEM_ALG, secret_key) as kem:
        return kem.decap_secret(ciphertext)


class MlDsaSigner:
    """Drop-in for guard.Signer. Holds the signing key; verify uses the public key."""

    def __init__(self, public_key: bytes, secret_key: bytes | None = None) -> None:
        self.public_key, self._secret = public_key, secret_key

    @classmethod
    def generate(cls) -> "MlDsaSigner":
        with _oqs().Signature(SIG_ALG) as s:
            pub = s.generate_keypair()
            return cls(pub, s.export_secret_key())

    def sign(self, data: bytes) -> bytes:
        if self._secret is None:
            raise RuntimeError("verify-only signer")
        with _oqs().Signature(SIG_ALG, self._secret) as s:
            return s.sign(data)

    def verify(self, data: bytes, sig: bytes) -> bool:
        with _oqs().Signature(SIG_ALG) as s:
            return s.verify(data, sig, self.public_key)
