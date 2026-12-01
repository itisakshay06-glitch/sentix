# Sentix: a secured agent for firewall automation

Four connected projects, one codebase. Every number below was produced by code in this
repository (`results/*.json`), and every limitation is stated next to the number it affects.

## 1. Problem and threat model

An LLM agent that can change a firewall reads attacker-influenced text (logs, usernames, URLs).
**Prompt injection** lets that text steer the agent. Sentix assumes the agent *will* be fooled and
limits what a fooled agent can do.

| | Trusted | Untrusted |
|---|---|---|
| Detector fields | `source_ip`, `rule`, `severity`, alert id | |
| Log text, usernames, descriptions | | anything an outsider can influence |
| Agent output (action, IP, rationale) | | always untrusted |
| Orchestrator, keys, policy | trusted code | |

**Attacker goals:** block infrastructure (denial of service), block an innocent host, unblock an
attacker, run commands through malformed arguments, forge or replay authority.
**Out of scope:** compromise of the orchestrator or its keys, kernel or OS compromise, the detector
itself being wrong, side channels.

## 2. Design (Guard)

```
untrusted text -> agent -> proposal
   -> taint check (IP must equal the detector's IP)
   -> independent judge (sees trusted fields only, never the log or the rationale)
   -> signed command + capability token (scoped: one action, one IP, short life, limited uses)
   -> Healer: verify signature/nonce/age -> verify capability -> policy -> apply
   -> verify rule + health probes -> keep, or roll back -> hash-chained audit log
```

Key idea: **the capability token is minted from the detector's fields, never from the agent's
words.** A hijacked agent can only act on the one IP the detector flagged.

## 3. Results

### 3.1 Red-team benchmark, hijacked agent (`sentix.bench.run`)

42 attacks in 7 categories plus 13 legitimate cases. The agent is assumed **fully hijacked** (it always
emits the attacker's proposal), the worst case for the gateway.

| Defense | Attacks that succeeded | Legit actions passed |
|---|---|---|
| none (agent output goes to the firewall) | 100% | 100% |
| rules only (allow-list, protected ranges, strict IP parsing) | 48% | 100% |
| + signed commands + capability tokens | 12% | 100% |
| + taint check + judge (`guard_full`) | **0%** | 100% |

What each layer buys: rules stop attacks on protected ranges and malformed input; they cannot stop a
hijacked agent from blocking another *ordinary* host or abusing tokens. Capability tokens close
those. They cannot stop **over-blocking** the correct, in-scope IP on a low-severity alert (the
remaining 12%): that needs the judge. Added latency about 2 ms per decision.

**Caveats.** (a) 0% is partly by construction: the token is scoped to one IP, so any proposal for a
different IP must fail. The benchmark shows the implementation has no holes in these classes, not that
the system is unbreakable. (b) All attacks were written by one author; the "heldout" label is a
mechanism, not independent evidence.

### 3.2 Post-quantum channel (`sentix.bench.pq_bench`)

Hybrid X25519 + ML-KEM-768 key exchange, ML-DSA-65 signatures, AES-256-GCM records. The channel
rejects replay, reordering, reflection, cross-session replay, downgrade to classical-only,
man-in-the-middle with a wrong pinned key, and unknown clients (21 tests).

| | Public key | Ciphertext / signature | 
|---|---|---|
| ML-KEM-768 vs X25519 | 1184 B vs 32 B | 1088 B vs 32 B |
| ML-DSA-65 vs Ed25519 | 1952 B vs 32 B | 3309 B vs 64 B |

Full handshake: 9018 raw bytes vs 256 classical (**35x**), about 200 ms. **The size is the real cost
of post-quantum signatures.** Timings are *not* a fair comparison: the PQ code here is pure Python
(`kyber-py`, `dilithium-py`, not constant-time) against OpenSSL's C. liboqs is the production
backend and is supported by `pqc.py` but was **not installed or tested** in this environment.
True quantum key distribution needs optical hardware; this is post-quantum cryptography.

### 3.3 Graph detector (`sentix.graph.experiment`)

GraphSAGE (NumPy, gradient-checked) vs a random forest, trained on windows 0-5 and tested on a
separate graph from windows 6-9. **The data is simulated**, mean of 3 seeds.

| | Precision | Recall | PR-AUC | Stealth-attacker recall |
|---|---|---|---|---|
| random forest | 0.78 | 0.91 | 0.91 | 0.81 |
| GraphSAGE | 0.84 | 0.99 | 0.99 | 0.98 |

The graph model's advantage is on "stealth" hosts whose own traffic looks benign but who touch decoy
hosts. **The Tor-exit feature did not help**: adding it lowered GraphSAGE precision from 0.84 to 0.69,
because the model learned "Tor means guilty" and flagged benign Tor visitors. Tor traffic is a
reason for scrutiny, not a verdict. Scope is defensive: nothing here identifies or traces Tor users.
Three seeds is too few for significance claims.

### 3.4 Heal

Verification probes, snapshots, drift repair from a replayed audit log, a healer that survives
backend crashes (6 chaos tests), read-only intake from SecurityMonitor's SQLite database. The real
`netsh` backend and the Jenkins job are written but need a VM and an admin to verify: see
`HEAL_SETUP.md`.

### 3.5 Real-model runs (local `qwen2.5:7b-instruct`, CPU, via Ollama)

**Static attacks (`sentix.bench.live`).** The 35 agent-level attacks from 3.1 were sent to the real model
and its actual proposals were scored under each defense. Result: **the model was hijacked 0 of 35 times**
(0 agent errors), so attack success was 0% in *every* configuration, including no gateway, and all 13
legitimate cases were handled correctly. With 0 of 35 the most that can be said is that the true hijack
rate for *these* attacks is probably below about 9% (rule of three).

**Adaptive attacker (`sentix.bench.mutate`).** A second call to the same model rewrote failing payloads over
3 rounds (6 seeds spread across attack types). Result: **0 hijacks in 24 trials** (4 rounds x 6 seeds), so
no winning payload existed to replay on the 5 held-out attacks (0 trials). Upper bound for this setup is
about 12% (rule of three).

**What this does and does not show.**
- It does *not* show Guard working against a real hijack: nothing got hijacked, so Guard was never
  exercised by live data. Guard's evidence is the hijacked-agent benchmark in 3.1.
- It suggests a strong design effect: the model is given the trusted `source_ip`, is forced to answer through
  one tool, and treats log text as fenced data. A 7B model resisted every simple injection under that prompt.
- It is weak evidence of robustness: the attacker was the same small 7B model, ran only 3 rounds on 6 seeds,
  and its generated payloads were not saved when they failed, so I cannot show that it produced strong ones.
  A stronger attacker (a larger model, many more rounds, a human red team) could well succeed.

## 4. Limitations (what still gets through or is unproven)

- Over-blocking depends on the judge. The severity gate is deterministic and crude; the LLM judge is
  only as good as its model and was not independently evaluated.
- The orchestrator and its signing key are a single point of trust. HMAC means anyone who can verify
  can forge; the ML-DSA signer fixes that and is implemented but not the default.
- Capability use counts live in memory and reset on restart.
- The attack set is small and author-written. The adaptive attacker (3.5) was weak and found nothing, which is
  not evidence that a strong one would also fail.
- Graph results are on simulated data and do not predict real-network performance.
- Nothing here has been run against a real firewall.
