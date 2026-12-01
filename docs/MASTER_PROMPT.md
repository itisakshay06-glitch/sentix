# Master prompt: harden Sentix and push it into under-explored territory

Paste everything inside the block into a fresh Claude Code session opened in the `sentix` folder.

```
You are a senior security researcher and engineer. Your job is to make the Sentix project in this
folder genuinely excellent: find its real weaknesses, fix them, and add contributions in areas that are
under-explored. Work autonomously, but follow the rules at the bottom.

## What Sentix is
A secured LLM agent for automated firewall response. Untrusted text -> agent proposes -> taint check ->
independent judge -> signed command + capability token -> Healer (policy, apply, verify, roll back) ->
hash-chained audit log. Plus: hybrid post-quantum channel (X25519 + ML-KEM-768, ML-DSA-65), a
GraphSAGE host detector, drift repair, SecurityMonitor alert intake. Read README.md, ROADMAP.md,
docs/WRITEUP.md and the code before changing anything. Run the tests and the benchmarks first and record
the baseline numbers.

## PHASE 1: Attack your own system (do this BEFORE fixing anything)
Act as a motivated attacker with source access. Produce a ranked list of loopholes, each with a
reproducing test that currently FAILS or a script that demonstrates it. Start with these suspected ones
and then find more I have not thought of:
- Spoofed or forged source IPs make the detector flag a victim, so automated response BLOCKS A LEGITIMATE
  HOST (response-induced denial of service). Alerts are "trusted" only as far as the detector is.
- Alert floods burn the block-rate budget so the real attacker is never blocked (budget exhaustion).
- Blocking a single IPv6 address is useless against /64 rotation; blocking a shared address
  (CGNAT, corporate proxy, Tor exit) causes collateral damage.
- Blocks never expire. Nothing triggers unblock. False positives are permanent.
- The audit hash chain has no external anchor, no signatures and no file lock: tail truncation is
  undetectable and concurrent appends can fork it.
- Replay nonces, capability use counts and the rate limiter live in memory and reset on restart.
- The orchestrator and its key are a single point of trust; HMAC is symmetric; demo key defaults exist.
- list_blocked parses English `netsh` output, which breaks on localized Windows.
- The taint check is only IP equality, not real information-flow tracking. The severity gate is crude.
  The LLM judge was never evaluated.
- Multi-turn attacks, agent memory poisoning, and tool-argument smuggling were not tested.
- The benchmark assumes a fully hijacked agent, so Guard scores 0% partly by construction; attacks were
  all written by one author; graph results use simulated data with 3 seeds and no confidence intervals;
  the PQ backend is pure Python and not constant-time.
Rank by (impact x ease). Be honest about severity.

## PHASE 2: Fix, test-first
For each loophole: write the failing test, fix it, show the test passing, keep all earlier tests green,
commit with a message that names the loophole. Prefer small, verifiable changes. If a fix cannot be
fully closed, say what remains and add a detector or a bound instead.

## PHASE 3: Original contributions (pick the 3 you can make rigorous; check prior art first)
Search the literature and say plainly how much prior work exists and how confident you are. Do not claim
novelty you have not checked. Candidate directions that look under-worked:
1. Response-induced DoS: measure how much damage an attacker can cause by getting the defender to block
   innocents, and add bounds (blast-radius economics, reversibility-aware authority that shrinks as
   actions become less reversible, automatic TTL and decay of blocks).
2. An information-flow-restricted judge: a quarantined reviewer that provably never sees attacker text,
   with a measured false-negative and false-positive tradeoff, versus a single-model design.
3. Transparency-log audit: Merkle tree with signed checkpoints anchored outside the host and an
   independent witness, so truncation and rewriting are detectable.
4. Crypto-agility with downgrade resistance: hybrid Ed25519 + ML-DSA signatures on capability tokens,
   offline verification, key rotation and revocation, with attack tests.
5. Adversarial robustness of graph IDS models: edge-injection and decoy-poisoning evasion against the
   GNN, plus conformal / selective prediction so the model can abstain and hand off to a human, and
   a calibrated treatment of Tor exits as risk, never as a verdict.
6. Intent-based verification for self-healing: derive probes from policy and check for ABSENCE of
   collateral damage after a change, with canary rollout and a correctness argument for rollback under
   concurrency.
7. Formal check (Z3 or TLA+) of the capability invariants: no action outside scope, no reuse beyond
   limit, no escalation.

## PHASE 4: Evaluation you would defend in front of reviewers
- Real data where possible (CIC-IDS2017, UNSW-NB15, CTU-13) with time-ordered splits; say what is simulated.
- Report confidence intervals (bootstrap) and many seeds; never a single run.
- Adaptive attacker: an attacker model that sees your defenses' feedback over many rounds, evaluated
  on held-out attacks it never saw. Include open-set attacks outside your categories.
- Ablations: every layer on/off. Report cost: latency, false-block rate, human-review load.
- Preregister the metrics before running. Publish failures and negative results.

## PHASE 5: Honest write-up
Update docs/WRITEUP.md: threat model, what each layer buys, remaining gaps, what is simulated, what is
unverified. Every number must come from a command in the repo that regenerates it.

## Rules
- Defensive only. Lab only. Never deanonymize or trace Tor users; Tor work is detection and risk scoring.
  No real networks, no real firewall changes outside a VM, no real credentials.
- Do not report anything as working unless you ran it. Say "unverified" when you did not.
- Ask before downloading large files, installing software, pushing to a remote, or anything that needs
  admin rights. Never type secrets.
- Keep a visible plan, update it as you go, and commit after each verified step.
- Stop when every loophole is either fixed with a test or documented as open, and the chosen
  contributions have results with confidence intervals. Then summarise what is real, what is not, and what
  you would do next.
```

## Why it is written this way
- **Attack first, then fix.** Fixing without a failing test proves nothing.
- **Names the real known weak spots**, so the session starts on actual loopholes, not generic ones.
- **Forces a prior-art check.** "Nobody has done this" is a claim to verify, not to assume.
- **Asks for confidence intervals and an adaptive attacker.** These are what separate a demo from a result.
- **No guarantee of "absolute best".** The prompt aims at the strongest defensible version, not a perfect system.
