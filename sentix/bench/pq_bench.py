"""Step 3.5: post-quantum vs classical cost.   python -m sentix.bench.pq_bench

Read the numbers carefully:
  * SIZES are exact and implementation-independent. They are the real cost of going PQ.
  * TIMES compare a pure-Python PQ backend against C-backed classical code (OpenSSL), so the
    time ratio is wildly pessimistic for PQ. A C backend (liboqs) is typically orders of
    magnitude faster. Treat times as "fine for this project", not as a fair benchmark.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import statistics
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from .. import channel, pqc


def ms(fn, n: int) -> float:
    samples = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t) * 1000)
    return round(statistics.median(samples), 3)


def run() -> dict:
    msg = b"block_ip 203.0.113.5"
    out: dict = {"pq_backend": pqc.BACKEND}

    # --- key agreement ---
    kpub, ksec = pqc.kem_keypair()
    ct, _ = pqc.kem_encapsulate(kpub)
    xa, xb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    out["key_agreement"] = {
        "ML-KEM-768": {"keygen_ms": ms(pqc.kem_keypair, 15), "encaps_ms": ms(lambda: pqc.kem_encapsulate(kpub), 15),
                       "decaps_ms": ms(lambda: pqc.kem_decapsulate(ksec, ct), 15),
                       "public_key_bytes": len(kpub), "ciphertext_bytes": len(ct)},
        "X25519": {"keygen_ms": ms(X25519PrivateKey.generate, 300),
                   "exchange_ms": ms(lambda: xa.exchange(xb.public_key()), 300),
                   "public_key_bytes": 32, "ciphertext_bytes": 32},
    }

    # --- signatures ---
    s = pqc.MlDsaSigner.generate()
    sig = s.sign(msg)
    ed = Ed25519PrivateKey.generate()
    edsig = ed.sign(msg)
    edpub = ed.public_key()
    key = os.urandom(32)
    mac = hmac.new(key, msg, hashlib.sha256).digest()
    out["signatures"] = {
        "ML-DSA-65": {"keygen_ms": ms(pqc.sig_keypair, 8), "sign_ms": ms(lambda: s.sign(msg), 8),
                      "verify_ms": ms(lambda: s.verify(msg, sig), 8),
                      "public_key_bytes": len(s.public_key), "signature_bytes": len(sig)},
        "Ed25519": {"keygen_ms": ms(Ed25519PrivateKey.generate, 300), "sign_ms": ms(lambda: ed.sign(msg), 300),
                    "verify_ms": ms(lambda: edpub.verify(edsig, msg), 300),
                    "public_key_bytes": 32, "signature_bytes": len(edsig)},
        "HMAC-SHA256 (current Guard default)": {
            "sign_ms": ms(lambda: hmac.new(key, msg, hashlib.sha256).digest(), 3000),
            "verify_ms": ms(lambda: hmac.compare_digest(hmac.new(key, msg, hashlib.sha256).digest(), mac), 3000),
            "public_key_bytes": 0, "signature_bytes": len(mac),
            "note": "shared secret: anyone who can verify can also forge"},
    }

    # --- full handshake (hybrid PQ, as built) ---
    cid, sid = pqc.MlDsaSigner.generate(), pqc.MlDsaSigner.generate()

    def handshake():
        c = channel.Client(cid, sid.public_key)
        sv = channel.Server(sid, cid.public_key)
        hello = c.hello()
        sh = sv.respond(hello)
        fin, cs = c.finish(sh)
        sv.complete(fin)
        return hello, sh, fin

    hello, sh, fin = handshake()
    # Raw field bytes on both sides (no JSON/base64 framing), so the comparison is like for like.
    raw_pq = (32 + len(kpub) + 32) + (32 + len(ct) + 32 + len(sig)) + len(sig)
    raw_classical = (32 + 32) + (32 + 32 + 64) + 64   # X25519 + nonce; X25519 + nonce + Ed25519 sig; Ed25519 sig
    out["handshake"] = {
        "hybrid_pq_total_ms": ms(handshake, 5),
        "hybrid_pq_raw_bytes": raw_pq,
        "hybrid_pq_json_wire_bytes": len(hello) + len(sh) + len(fin),
        "classical_equivalent_raw_bytes": raw_classical,
        "size_ratio": round(raw_pq / raw_classical, 1),
    }

    # --- record layer cost ---
    cs, ss, *_ = _session(cid, sid)
    out["records"] = {"seal_open_1KB_ms": ms(lambda: ss.open(cs.seal(b"x" * 1024)), 300), "overhead_bytes": 8 + 16}
    return out


def _session(cid, sid):
    c, s = channel.Client(cid, sid.public_key), channel.Server(sid, cid.public_key)
    fin, cs = c.finish(s.respond(c.hello()))
    return cs, s.complete(fin)


def print_report(r: dict) -> None:
    print(f"\nPQ backend: {r['pq_backend']}\n")
    print(f"{'Key agreement':24}{'keygen ms':>11}{'op ms':>10}{'pub bytes':>11}{'ct bytes':>10}")
    for name, v in r["key_agreement"].items():
        op = v.get("encaps_ms", v.get("exchange_ms"))
        print(f"{name:24}{v['keygen_ms']:>11}{op:>10}{v['public_key_bytes']:>11}{v['ciphertext_bytes']:>10}")
    print(f"\n{'Signatures':38}{'sign ms':>9}{'verify ms':>11}{'pub bytes':>11}{'sig bytes':>11}")
    for name, v in r["signatures"].items():
        print(f"{name:38}{v['sign_ms']:>9}{v['verify_ms']:>11}{v['public_key_bytes']:>11}{v['signature_bytes']:>11}")
    h = r["handshake"]
    print(f"\nHandshake: hybrid PQ {h['hybrid_pq_total_ms']} ms, {h['hybrid_pq_raw_bytes']} raw bytes "
          f"({h['hybrid_pq_json_wire_bytes']} as JSON/base64) vs {h['classical_equivalent_raw_bytes']} raw bytes "
          f"classical ({h['size_ratio']}x larger)")
    print(f"Record layer: {r['records']['seal_open_1KB_ms']} ms per 1 KB seal+open, "
          f"{r['records']['overhead_bytes']} bytes overhead")
    if r["pq_backend"] == "pure-python":
        print("\nNote: this PQ backend is pure Python and the classical code is C (OpenSSL), so time ratios are "
              "pessimistic. Sizes are exact.\n")
    else:
        print(f"\nNote: PQ backend '{r['pq_backend']}' is native code, so times are comparable with the classical "
              "OpenSSL figures. Sizes are exact.\n")


def main() -> None:
    results = {}
    for name in pqc.available_backends():          # same measurements for every backend that is present
        with pqc.use_backend(name):
            results[name] = run()
            print_report(results[name])
    os.makedirs("results", exist_ok=True)
    with open(os.path.join("results", "pq_bench.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print("Saved results\\pq_bench.json")


if __name__ == "__main__":
    main()
