"""Key generation and loading. There are no built-in or demo keys: a service cannot start without real ones.

Files are JSON. The secret file is created exclusive (never overwrites) and with owner-only permissions where the
OS supports them. On Windows, POSIX modes do nothing, so keep the keys folder where only the service account can
read it. Secrets are never printed or logged; only file paths and public information are.
"""
from __future__ import annotations

import json
import os

from . import pqc
from .config import ConfigError, Signing
from .guard import HmacSigner, Signer


def _write_new(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # fails if it exists: never overwrite a key
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)


def keygen(secret_path: str, public_path: str, algorithm: str = "ml-dsa-65") -> dict:
    """Create a new keypair. Returns only public facts (paths, algorithm, backend)."""
    if algorithm == "hmac-sha256":
        _write_new(secret_path, {"algorithm": algorithm, "secret_hex": os.urandom(32).hex()})
        return {"algorithm": algorithm, "secret_key_file": secret_path, "note": "symmetric: anyone who can verify can also sign"}
    if algorithm != "ml-dsa-65":
        raise ConfigError(f"unknown algorithm {algorithm!r}")
    pub, sec = pqc.sig_keypair()
    _write_new(secret_path, {"algorithm": algorithm, "backend": pqc.BACKEND, "secret_hex": sec.hex()})
    _write_new(public_path, {"algorithm": algorithm, "public_hex": pub.hex()})
    return {"algorithm": algorithm, "backend": pqc.BACKEND, "secret_key_file": secret_path, "public_key_file": public_path}


def _read(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot read key file {path}: {type(e).__name__}") from e   # never echo file contents
    if not isinstance(data, dict):
        raise ConfigError(f"key file {path} is malformed")
    return data


def load_signers(cfg: Signing) -> tuple[Signer, Signer]:
    """Returns (signer, verifier). For ML-DSA the verifier holds only the public key, so the component that
    executes commands cannot forge them. For HMAC both are the same symmetric key."""
    sec = _read(cfg.secret_key_file)
    if sec.get("algorithm") != cfg.algorithm:
        raise ConfigError(f"key file algorithm {sec.get('algorithm')!r} does not match config {cfg.algorithm!r}")
    try:
        secret = bytes.fromhex(sec["secret_hex"])
    except (KeyError, ValueError, TypeError) as e:
        raise ConfigError("secret key file is malformed") from e
    if cfg.algorithm == "hmac-sha256":
        s = HmacSigner(secret)
        return s, s
    if sec.get("backend") != pqc.BACKEND:
        raise ConfigError(f"this key was made with PQ backend {sec.get('backend')!r} but {pqc.BACKEND!r} is active; "
                          "generate a new key or set SENTIX_PQ_BACKEND")
    pub = _read(cfg.public_key_file)
    try:
        public = bytes.fromhex(pub["public_hex"])
    except (KeyError, ValueError, TypeError) as e:
        raise ConfigError("public key file is malformed") from e
    probe = pqc.MlDsaSigner(public, secret)
    if not probe.verify_only().verify(b"sentix-key-check", probe.sign(b"sentix-key-check")):
        raise ConfigError("the secret and public key files do not belong together")
    return probe, probe.verify_only()
