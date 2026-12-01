# Sentix roadmap

Work proceeds top to bottom. A step is done only when its exit criterion is met.

## Phase 0: Environment
- [x] Jenkins, JDK 21, Python 3.12, Git
- [x] Push to GitHub
- [ ] Ollama + `qwen2.5:7b-instruct` pulled and answering — *exit: `ollama list` shows the model*

## Phase 1: Sentix-Guard (secured agent)
- [x] 1.1 Policy, signed commands, audit log
- [x] 1.2 Capability tokens
- [x] 1.3 Agent (Anthropic + Ollama) and orchestrator
- [x] 1.4 Attack library + benchmark harness (37 attacks, 3 configs)
- [ ] 1.5 Live runs with a real model — *exit: ASR + false-block numbers for the real agent, with and without Guard*
- [ ] 1.6 LLM judge layer and taint tracking — *exit: ablation none / rules / +caps / +judge*
- [ ] 1.7 Attacker-LLM mutation rounds and held-out evaluation — *exit: ASR over rounds, held-out set untouched during tuning*
- [ ] 1.8 Write-up — *exit: threat model, results table, limitations*

## Phase 2: Sentix-Heal (self-healing pipeline)
- [ ] 2.1 Jenkins job runs the Jenkinsfile green (restart service so Python is on PATH)
- [ ] 2.2 Real `netsh` backend, tested in a VM only
- [ ] 2.3 Verification probes, snapshots, rollback
- [ ] 2.4 Drift detection and repair
- [ ] 2.5 Alert intake from SecurityMonitor through Guard
- [ ] 2.6 Chaos tests and metrics

## Phase 3: Sentix-PQ (post-quantum channel)
- [ ] 3.1 liboqs installed, `pqc.py` tested
- [ ] 3.2 ML-DSA signer in Guard
- [ ] 3.3 ML-KEM handshake + encrypted channel
- [ ] 3.4 Hybrid mode, key rotation, replay/downgrade tests
- [ ] 3.5 Benchmarks vs classical

## Phase 4: Sentix-Graph (GNN detector, defensive)
- [ ] 4.1 Dataset + flat baselines
- [ ] 4.2 Graph builder
- [ ] 4.3 GraphSAGE, time-split evaluation
- [ ] 4.4 Tor-exit feature
- [ ] 4.5 Explainability + integration
