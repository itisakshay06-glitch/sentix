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
