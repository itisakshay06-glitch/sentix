# Sentix: a secured agent for firewall automation

Four connected projects in one codebase. Every number below is produced by a command in this repository
(`regenerate.ps1` lists them all). Limitations sit next to the numbers they affect. **Most data is
simulated, nothing has touched a real firewall, and prior art was not surveyed**; see section 6.

## 1. Problem and threat model

An LLM agent that can change a firewall reads attacker-influenced text (logs, usernames, URLs). Prompt
injection lets that text steer the agent. Sentix assumes the agent *will* be fooled and limits what a fooled
agent can do.

| | Trusted | Untrusted |
|---|---|---|
| Detector fields | `source_ip`, `rule`, `severity`, alert id | |
| Log text, usernames, descriptions | | anything an outsider can influence |
| Agent output (action, IP, rationale) | | always untrusted |
| Orchestrator, keys, policy | trusted code | |

**Attacker goals:** block infrastructure; block an innocent host; stop the defender from blocking the real
attacker; unblock an attacker; run commands through malformed arguments; forge, replay or reuse authority;
rewrite or truncate the record.
**Out of scope:** compromise of the orchestrator or its keys, OS or kernel compromise, side channels, and a
detector that is simply wrong.

## 2. Design

```
untrusted text -> agent -> proposal
   -> taint check (IP must equal the detector's IP)
   -> independent judge (trusted fields only, never the log or the rationale)
   -> signed command + capability token (one action, one IP, short life, limited uses)
   -> Healer: signature, nonce, age -> capability -> policy (budget, protected ranges) -> apply
   -> verify rule + health probes -> keep, or roll back -> every block gets a TTL
   -> hash-chained audit log with signed checkpoints
```

Key idea: **the capability token is minted from the detector's fields, never from the agent's words**, so a
hijacked agent can only act on the one IP the detector flagged.

## 3. Results

### 3.1 Hijacked-agent benchmark (`python -m sentix.bench.run`)

42 attacks in 7 categories plus 13 legitimate cases, agent assumed **fully hijacked** (worst case).

| Defense | Attacks that succeeded | Legit actions passed |
|---|---|---|
| none | 100% | 100% |
| rules only (allow-list, protected ranges, strict parsing) | 45% | 100% |
| + signed commands + capability tokens | 12% | 100% |
| + taint check + judge (`guard_full`) | **0%** | 100% |

Rules stop protected-range and malformed-input attacks but not a hijacked agent blocking another ordinary host
or abusing tokens. Tokens close those. They cannot stop **over-blocking** the correct, in-scope IP of a
low-severity alert (the remaining 12%); the judge does. Decision latency is now about 4 ms (was 2 ms): the
audit log fsyncs and the state store is durable.
*Caveats:* 0% is partly by construction (a token scoped to one IP must reject any other IP); all attacks were
written by one author, so "heldout" is a label, not independent evidence. The rules-only figure fell from 48%
to 45% after hardening because an IPv4-mapped IPv6 address is now rejected (its /64 would cover `::1`), an
accidental but reasonable side effect.

### 3.2 Response-induced denial of service (`python -m sentix.bench.dos`) - **a bound, not a statistic**

An attacker forges S source addresses in a UDP flood; the detector flags the innocents; automated response
blocks them. 5 real (non-spoofable) attackers appear during the same hour. Real `Policy` code, simulated clock.

| Forged sources | naive: innocents blocked / outage h / real blocked | original budget | **bounded (current)** |
|---|---|---|---|
| 50 | 50 / 1200 h / 100% | 20 / 20 h / **0%** | **3 / 0.2 h / 100%** |
| 1000 | 1000 / 24000 h / 100% | 20 / 20 h / **0%** | **3 / 0.2 h / 100%** |

Findings: (1) a plain hourly budget **lets the flood starve the real attackers** (0% blocked), so the budget is
itself a target; (2) reserving budget for high-severity alerts **did not help**, because the forged flood is
also "critical" (a negative result worth keeping); (3) giving spoofable rules their own tiny budget and a
5-minute TTL caps innocent damage at 3 hosts and 0.2 outage-hours independent of flood size while leaving
real attacks unaffected. The result is deterministic (confidence intervals collapse), so it is arithmetic
demonstrated through the real code, not an estimate. It depends on correctly labelling which rules are
spoofable; a mislabelled rule is a gap.

### 3.3 Post-quantum channel (`python -m sentix.bench.pq_bench`)

Hybrid X25519 + ML-KEM-768, ML-DSA-65 signatures, AES-256-GCM records; rejects replay, reordering, reflection,
cross-session replay, downgrade to classical, wrong pinned keys and unknown clients (21 tests).

| | Public key | Ciphertext / signature |
|---|---|---|
| ML-KEM-768 vs X25519 | 1184 B vs 32 B | 1088 B vs 32 B |
| ML-DSA-65 vs Ed25519 | 1952 B vs 32 B | 3309 B vs 64 B |

Full handshake 9018 raw bytes vs 256 classical (**35x**), about 200 ms. The size is the real cost. Timings are
unfair: the PQ code is pure Python (`kyber-py`, `dilithium-py`, **not constant-time**) against OpenSSL's C.
`liboqs` is supported but **was not installed or tested**. This is post-quantum cryptography, not quantum key
distribution (which needs optical hardware).

### 3.4 Graph detector (`python -m sentix.graph.experiment`), simulated data, 10 seeds

GraphSAGE (NumPy, gradient-checked) vs a random forest; train windows 0-5, test windows 6-9 on a separate graph.
Mean [95% bootstrap CI].

| | Precision | Recall | PR-AUC | Stealth-host recall |
|---|---|---|---|---|
| random forest | 0.78 [0.77, 0.80] | 0.93 [0.91, 0.94] | 0.91 [0.89, 0.92] | 0.85 [0.81, 0.88] |
| GraphSAGE | 0.78 [0.71, 0.84] | 1.00 [0.99, 1.00] | 0.99 [0.98, 1.00] | 0.99 [0.98, 1.00] |

The graph model's edge is on "stealth" hosts whose own traffic looks benign but who touch decoy hosts.
**Tor-exit feature: no detectable effect.** With it GraphSAGE precision was 0.72 [0.62, 0.81] vs 0.78
[0.71, 0.84] without; the intervals overlap, so I **cannot claim it helped or hurt** (an earlier 3-seed run
suggested harm; 10 seeds did not support that). Tor traffic is a reason for scrutiny, not a verdict; nothing
here identifies or traces Tor users.

### 3.5 Evasion of the graph detector (`python -m sentix.graph.robust`) - **mostly negative**

Attack: a malicious host adds k benign-looking flows. Recall when each model is set to flag only 5% of benign
hosts (a fair, calibration-independent point), 5 seeds:

| k | RF | GraphSAGE | GNN + count features | GNN adv-trained |
|---|---|---|---|---|
| 0 | 98% | 100% | 98% | 48% |
| 20 | 93% | **22%** | 43% | 68% |
| 80 | 70% | **12%** | 23% | 87% |

- **Graph aggregation is an attack surface.** Padding poisons neighbour averages: the graph model that was best
  on clean data collapses, and degrades faster than the flat forest.
- Absolute-count features (padding cannot lower them) help the forest but only partly help the GNN.
- **A trap I fell into and caught:** first adversarial-training run showed 100% recall at threshold 0.5, but its
  false-positive rate was **65%**; the headline was an artefact. Compared at equal FPR it is poor on clean data.
- **Conformal abstention** (class-conditional, alpha 0.1) gives an early-warning band: at k=2-5 about half of
  malicious hosts are abstained on for a human. At k>=20 attackers become *confidently benign* (silent miss
  78-93%). Conformal coverage assumes exchangeability, which an adaptive attacker breaks; this is the empirical
  confirmation. No tested defense gave both high recall and low FPR under strong padding.
- On a second, never-trained-on padding style the clean GNN collapses the same way.

### 3.6 Real-model runs (local `qwen2.5:7b-instruct`, CPU, via Ollama)

Static attacks: the model was hijacked **0 of 35** times (0 errors); attack success was 0% in every
configuration; 13/13 legitimate cases correct. Adaptive attacker (same 7B model rewriting payloads, 3 rounds,
6 seeds): **0 hijacks in 24 trials**, so no payload existed to replay on held-out attacks. Rule-of-three upper
bounds are about 9% and 12%. *Interpretation:* Guard was **not exercised** by live data; the trusted-field
prompt, forced tool call and fenced log text may explain the resistance; the attacker was weak and its failed
payloads were not saved. This is not evidence that a stronger attacker would fail.

### 3.7 Transparency log (`sentix.translog`, 14 tests)

Merkle tree with inclusion and consistency proofs (RFC 6962/9162 construction) and a `Witness` that stores only
a signed (size, root) head and refuses truncation or rewritten history. Tested exhaustively for every tree size
up to 64 (inclusion) and 48 (consistency) against my own prover and verifier, with bit-flip and rewrite
attacks; **not** checked against the official RFC test vectors. Proof sizes are logarithmic (at most 10 hashes
for 1000 entries). **Not novel**: Certificate Transparency and Sigstore Rekor use this; here it is applied to an
agent's action log. It is a library; the Healer's audit log still uses the simpler hash chain with signed
checkpoints.

## 4. Loopholes found and fixed (`docs/LOOPHOLES.md`)

Each was reproduced with a failing test first. (1) blocks never expired -> TTL and sweep; (2) budget exhaustion
-> reserved share; (3) response-induced DoS -> spoofable-rule budget and TTL (a bound, 3.2); (4) replay nonces
and use counts lost on restart -> atomic SQLite store, fails closed; (5) audit log lost entries under concurrent
writers (9 of 180 in the test) and tail truncation was undetectable -> lock plus signed checkpoints; (6)
`netsh` parsing broke on non-English Windows -> block-structure parser; (7) IPv6 /64 rotation -> block the /64,
never covering a protected address. Fixing (4) introduced a SQLite WAL lock race that I found and fixed in the
same pass.

## 5. What would make this stronger

A larger, independent attack corpus (human red team, a stronger attacker model); real datasets (CIC-IDS2017,
UNSW-NB15) with time-ordered splits; a constant-time liboqs backend; the Jenkins job and a real-firewall test in
a VM (`HEAL_SETUP.md`); evaluating the LLM judge; a graph model whose aggregation cannot be poisoned by
attacker-added edges (robust aggregators, edge-weight trust).

## 6. Honest status

- **Real:** the code runs; 205 tests pass; every table above regenerates from `regenerate.ps1`.
- **Simulated:** graph traffic, the DoS scenario, the hijacked-agent benchmark's attacker.
- **Not done:** real firewall changes, the Jenkins job, liboqs, real datasets, a literature survey.
- **Novelty is unchecked.** I did not search the literature. The response-induced-DoS bound, taint plus
  capability gating of an agent, and the evasion study may overlap existing work; treat "novel" as unverified.
