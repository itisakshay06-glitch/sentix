# Sentix roadmap

Work proceeds top to bottom. A step is done only when its exit criterion is met.

## Phase 0: Environment
- [x] Jenkins, JDK 21, Python 3.12, Git
- [x] Push to GitHub
- [~] Ollama installed; `qwen2.5:7b-instruct` downloading — *exit: `ollama list` shows the model*

## Phase 1: Sentix-Guard (secured agent)
- [x] 1.1 Policy, signed commands, audit log
- [x] 1.2 Capability tokens
- [x] 1.3 Agent (Anthropic + Ollama) and orchestrator
- [x] 1.4 Attack library + benchmark harness (42 attacks, 4 configs)
- [x] 1.5 Live runs with a real model: 7B model hijacked 0/35 times; attack success 0% in every config (Guard not exercised)
- [x] 1.6 Taint tracking + judge layer; ablation 100% / 48% / 12% / 0%
- [x] 1.7 Attacker-LLM mutation: 0 hijacks in 24 trials; no corpus, so held-out replay had 0 trials (weak attacker, inconclusive)
- [x] 1.8 Write-up: `docs/WRITEUP.md` includes the real-model results and their limits

## Phase 2: Sentix-Heal (self-healing pipeline)
- [x] 2.1 Jenkins job `sentix`: build #2 SUCCESS (237 tests, dry-run heal, benchmark). Build #1 failed on a Windows Application Control block; tests now skip with a reason if the native module cannot load
- [x] 2.2 Real `netsh` backend verified in Windows Sandbox: 14/14 checks (`docs/evidence/`)
- [x] 2.3 Verification probes, snapshots, rollback
- [x] 2.4 Drift detection and repair (from replayed audit log)
- [x] 2.5 Alert intake from SecurityMonitor (read-only SQLite) through Guard
- [x] 2.6 Chaos tests (6) and a hardened healer

## Phase 3: Sentix-PQ (post-quantum channel)
- [~] 3.1 `pqc.py` tested on a pure-Python backend; liboqs (C) NOT installed or tested
- [x] 3.2 ML-DSA signer works as a Guard signer
- [x] 3.3 Hybrid X25519 + ML-KEM-768 handshake + AES-GCM channel
- [x] 3.4 Rekeying, replay / reorder / reflection / downgrade / MITM tests
- [x] 3.5 Benchmarks vs classical (`python -m sentix.bench.pq_bench`)

## Phase 4: Sentix-Graph (GNN detector, defensive)
- [x] 4.1 Simulated flows + random-forest baseline (real datasets not used)
- [x] 4.2 Graph builder
- [x] 4.3 NumPy GraphSAGE (gradient-checked), time-split evaluation
- [x] 4.4 Tor-exit feature, measured over 10 seeds: no detectable effect (confidence intervals overlap)
- [x] 4.5 Occlusion explanations + alerts into Guard

## Hardening program (H1-H5)
- [x] H1 Attack own system: 7 loopholes ranked in `docs/LOOPHOLES.md`, each reproduced by a failing test
- [x] H2 Fixes, one commit per loophole (expiry, budget, spoof bound, durable state, audit lock + checkpoints, netsh locale, IPv6 /64)
- [x] H3 Contributions: DoS blast-radius bound; graph evasion + conformal (mostly negative); Merkle transparency log
- [x] H4 Confidence intervals: graph experiments use 10 and 5 seeds with bootstrap CIs; DoS result is deterministic (stated)
- [x] H5 Write-up rewritten from regenerated numbers; unverified items listed in section 6
- [ ] Open: Jenkins job (2.1) and real-firewall VM test (2.2) need you; real datasets, liboqs, literature survey not done

## Follow-up round
- [x] OpenSSL-backed ML-KEM / ML-DSA backend, cross-checked against the pure-Python one (handshake 2.5 ms)
- [x] Prior-art spot check: `docs/PRIOR_ART.md` (most ideas are not new; budget starvation had no direct hit)
- [x] Loophole 8 (fence escape, invisible Unicode) fixed; 16-technique suite: 7B hijacked 0/16 (0/51 overall)
- [x] Real data (CTU-13): loader, tests, experiment. RESULT: negative/inconclusive, graph model does not beat the forest
- [x] Human red-team console `python -m sentix.bench.redteam`
- [x] Windows Sandbox enabled, restarted, real-firewall test passed 14/14
- [x] qwen2.5:14b downloaded; 14B-attacker-vs-7B-agent study launched (result in `docs/WRITEUP.md` 3.9 when finished)
- [x] Jenkins `sentix` job created and green
- [x] 14B attacker vs 7B agent: first real hijack (1/6 seeds, round 2, an `unblock_ip` via a fake incident notice); Guard stopped it (token is block-only). Evidence in `docs/evidence/`

## Service round (what was missing for it to actually run)
- [x] `python -m sentix` CLI: keygen, check-config, run, status, checkpoint
- [x] Strict config (`sentix.example.toml`); keys with no built-in/demo keys (`keys.py`); a BOM from Windows editors is accepted
- [x] Service loop wiring intake, agent, Guard, expiry, drift, checkpoints (`service.py`); cursor survives restarts
- [x] JSON logs (never the raw alert text) and Prometheus metrics on 127.0.0.1 (`obs.py`); budget-exhaustion warning
- [x] Hard time limit on agent and judge calls (found by a real run: one stuck call stalled the pipeline)
- [x] Linux `nftables` backend (dry-run and parsing tested; NOT run on a real kernel)
- [x] Exhaustive verification of the real capability/policy code over a closed universe + mutation check (7/7 caught)
- [ ] Z3 proof: blocked by Windows Application Control on this machine (see `docs/FORMAL.md`)
- [ ] nftables on a real Linux kernel; key rotation automation; separate orchestrator/executor; installer or Windows service
- [ ] LLM-judge evaluation; agent hardening comparison; real alert-stream budget study (see `docs/NEXT_PROMPT.md`)
