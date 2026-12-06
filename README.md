# sentix

Self-healing firewall automation with a secured agent and post-quantum signing.

## How it works

```
detector alert -> agent proposes action -> signed command
   -> Healer: verify signature/nonce/age -> policy check -> apply to firewall
   -> verify rule exists AND health check passes -> else roll back
   -> hash-chained audit log
```

| Module | Role |
|---|---|
| `sentix/policy.py` | Deny-by-default allow-list of actions, protected networks, block rate limit |
| `sentix/guard.py` | Signed commands, replay and staleness protection, tamper-evident audit log |
| `sentix/capability.py` | Scoped, expiring, limited-use capability tokens (no broader than /24, max 1 h, revocable) |
| `sentix/firewall.py` | `WindowsFirewall` (netsh, **dry-run by default**) and an in-memory backend |
| `sentix/healing.py` | The apply / verify / rollback loop |
| `sentix/pqc.py` | ML-KEM-768 key exchange and ML-DSA-65 signatures (optional, needs liboqs) |

## Agent security model

The agent can only *propose*. Anything it emits is untrusted until it is signed, fresh,
unique, on the action allow-list, and outside protected ranges. IPs are parsed with
`ipaddress` and passed to `netsh` as list arguments (no shell), so a prompt-injected
"IP" cannot become a command.

## Quantum note

True quantum key distribution needs optical hardware. This project uses post-quantum
cryptography (NIST ML-KEM / ML-DSA), which runs in software. `HmacSigner` is the
stdlib default; `pqc.MlDsaSigner` is a drop-in replacement.

## Run

```powershell
python -m unittest discover -s tests -v
python -m sentix.demo
```

Real firewall changes need an elevated process and `WindowsFirewall(dry_run=False)`.

## Roadmap

1. Feed alerts from the SecurityMonitor project (separate repo) into signed commands.
2. LLM agent that proposes actions from alert context, under the guard above.
3. Switch signing to ML-DSA and add ML-KEM encrypted agent-to-pipeline transport.
4. Jenkins job triggered by webhook; `Jenkinsfile` here is the starting point.

## Added during hardening (see docs/LOOPHOLES.md and docs/WRITEUP.md)

| Module | Role |
|---|---|
| `sentix/expiry.py` | Every block has a TTL; `sweep()` removes expired rules; ledger survives restarts |
| `sentix/state.py` | Atomic SQLite store for replay nonces, token use counts, revocations; fails closed |
| `sentix/translog.py` | Merkle transparency log with inclusion/consistency proofs and an off-host `Witness` |
| `sentix/judge.py`, `sentix/taint.py` | Independent judge (trusted fields only) and taint check |
| `sentix/channel.py`, `sentix/pqc.py` | Hybrid X25519 + ML-KEM-768 channel, ML-DSA-65 signatures |
| `sentix/graph/` | GraphSAGE host detector, evasion and conformal study (simulated data) |
| `sentix/bench/` | Hijacked-agent benchmark, DoS bound, live-model and adaptive-attacker runs, PQ and stats |

Regenerate every number in the write-up with `.\regenerate.ps1`.

## Running it (new)

```powershell
python -m sentix keygen --out keys
copy sentix.example.toml sentix.toml        # edit it
python -m sentix check-config sentix.toml
python -m sentix run sentix.toml --once     # or without --once to keep running
python -m sentix status sentix.toml
```

Safe by default: in-memory firewall, dry-run, no agent. See `docs/OPERATIONS.md` for the runbook, metrics and failure
behaviour. Modules added for this: `config.py` (strict validation), `keys.py`, `service.py` (the loop), `cli.py`,
`obs.py` (JSON logs, metrics), and an nftables backend in `firewall.py` (not yet run on a real Linux kernel).
