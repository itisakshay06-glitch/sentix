# Next prompt: finish what is left and develop Sentix to its best

Paste the block into a fresh Claude Code session opened in the `sentix` folder. It is written from the project's
real state: the strengths, the negative results, and what is still open.

```
You are a senior security engineer and researcher continuing the Sentix project in this folder. Work
autonomously, in the order below, keep a visible plan, and report every result honestly, including negative
ones. Read README.md, ROADMAP.md, docs/WRITEUP.md, docs/LOOPHOLES.md and docs/PRIOR_ART.md first, then run
`python -m unittest discover -s tests` and `.\regenerate.ps1` to confirm the baseline (237 tests green).

## What Sentix is (state as of the last commit)
A secured LLM agent for firewall response. Untrusted text -> agent proposes -> taint check -> independent judge
-> signed command + capability token -> Healer (policy, TTL, apply, verify, roll back) -> audit log. Plus a hybrid
X25519 + ML-KEM-768 / ML-DSA-65 channel, a GraphSAGE host detector, drift repair, SecurityMonitor intake.

## What is TRUE so far (do not overstate, do not forget the negatives)
- Hijacked-agent benchmark (58 attacks): none 100% -> rules 59% -> tokens 9% -> full Guard 0%; legit 100%.
  The 0% is partly by construction (a token scoped to one IP must reject any other IP).
- Real model: the 7B agent was hijacked 0 of 51 static attacks, but a 14B ATTACKER hijacked it in 1 of 6 seeds
  (a fake incident notice turned into an unblock_ip). Guard stopped it. One run, one seed won: an existence
  proof, not a rate. The agent layer is NOT robust; the gateway is what holds.
- Real firewall: 14/14 checks passed on real `netsh` inside Windows Sandbox. Jenkins build is green.
- Response-induced DoS: a plain block budget lets a forged flood starve real attackers (0% blocked); the bounded
  policy caps innocents at 3. Deterministic arithmetic, not a statistic. Closest thing to a gap in prior art.
- Graph detector: 99% recall on SIMULATED traffic, collapses under edge-padding evasion, and on REAL CTU-13
  botnet traffic (only 1 and 3 infected hosts) no model was usable (best TPR at 5% FPR = 0%). It does not beat
  the random forest. Treat the graph work as unproven.
- Prior art exists for almost every idea (CaMeL, arXiv 2610.09906 SIEM remediation proxy, structural attacks on
  graph NIDS, conformal NIDS, agent audit-trail drafts). The only unfound item was budget-starvation analysis,
  from two searches.

## Priorities, in order. Stop and report after each.

### 1. Close the agent-layer gap the 14B result exposed
- Re-run the adaptive study properly: >= 5 seeds per attack category, >= 10 rounds, the 14B model as attacker AND
  as the defended agent, fixed random seeds, results saved with confidence intervals. Save every winning payload
  to a corpus (the earlier runs lost failed payloads; keep both).
- Evaluate the LLM judge for real (it has never been measured): false-block rate on legitimate alerts and
  miss rate on the winning payloads, versus the deterministic severity gate. Report cost and latency.
- Try cheap agent hardening and MEASURE it (one change at a time): restating the trusted fields after the log,
  a two-stage "extract facts then decide" prompt, refusing any action whose IP is not the trusted IP before the
  model sees the log. Report which ones move the hijack rate and which do not.
- Add multi-turn and memory-poisoning attacks (the agent is stateless today; if you add memory, attack it).

### 2. Make the budget-starvation result publishable, or say why not
- Do a proper literature search on alert-flooding / rate-limit exhaustion against automated response (the
  earlier search was two queries). State plainly what exists.
- Replace the synthetic arrival model with a real alert stream: replay the CTU-13 flows through a simple
  detector and measure how an attacker-controlled flood changes which real attackers get blocked. Report
  stochastic results with confidence intervals, not just the closed-form bound.
- Consider smarter budgets (per-prefix, per-rule, token buckets, priority queues) and compare them honestly.

### 3. Fix or retire the graph detector
- Get more REAL data with approval (more CTU-13 scenarios, CIC-IDS2017, UNSW-NB15 raw files that include IPs).
  Ask before every download: name the file, source, size and licence.
- Redesign features for real flows (not the simulation's), use time-ordered and cross-scenario splits, and
  report PR-AUC and TPR at 5% FPR with intervals that account for few positives. Compare against strong flat
  baselines (gradient boosting, isolation forest).
- If it still cannot beat a random forest on real data, REMOVE the graph claims from the write-up and say so.
- Keep the evasion study; add a robust-aggregation or edge-trust defense and test it against padding.

### 4. Finish the open items
- Human red-team: run `python -m sentix.bench.redteam` (or write a short script for friends to use), collect real
  attempts into results/redteam.jsonl, and analyse any bypass of full Guard as a loophole with a failing test.
- liboqs: only if it installs cleanly (ask first; it needs a C build). Otherwise keep OpenSSL and say so.
- Systematic literature review: a written, cited survey of agent gating, response-induced DoS, graph NIDS
  robustness, conformal IDS, and agent audit logs. Cite only what you actually read; say which parts are
  excerpts.
- Formal check (Z3) of the capability invariants: no action outside scope, no reuse beyond limit, no
  escalation. Report what was proven versus tested.

### 5. Make it run like a product, not a prototype
- A single `sentix` CLI and config file (policy, protected ranges, budgets, keys, backend), with sane defaults
  and validation. A long-running service mode that tails SecurityMonitor's alerts through the full pipeline.
- A Linux backend (nftables/iptables) behind the same Firewall interface, tested the same way as `netsh` in a
  disposable environment (WSL or a container), never on the host.
- Key management: separate orchestrator and executor processes, ML-DSA signing as the default, key rotation,
  revocation, no demo keys. Persist everything that must survive a restart (already done for nonces and uses).
- Observability: structured logs, metrics for blocks/rejections/rollbacks/budget use, and an alert when the
  budget is nearly exhausted. A short operator runbook.
- CI: keep Jenkins green; add lint and a coverage report; make skipped-test counts visible so a skip can never
  hide a regression.

### 6. Write-up and release
Update docs/WRITEUP.md so every number comes from a command in `regenerate.ps1`; keep a "what did NOT work"
section; refresh docs/PRIOR_ART.md. Tag a release and describe plainly what is proven, what is simulated, and
what is unverified.

## Rules
- Defensive only, lab only. Never deanonymize or trace Tor users; Tor work is detection and risk scoring.
- Changes to a real firewall only inside Windows Sandbox or a container, never on the host.
- Never report something as working unless you ran it. Say "unverified" otherwise.
- Ask before: downloads (state file, source, size, licence), installs, admin or UAC actions, pushing, anything
  that spends money or an API key. Never type or store a secret; never print a password.
- Test first for every loophole; one commit per fix, with a message that names it.
- Prefer small, verifiable steps. If a result is negative, record it and move on; do not tune until it looks good.
- Keep results/ regenerable and put evidence you want to keep under docs/evidence/.

## Definition of done
Every priority above is either completed with evidence or explicitly marked "not done, because ...". The
write-up distinguishes proven, simulated and unverified. All tests and the Jenkins build are green. End with a
short summary: what is now real, what is still not, and what you would do next.
```

## Why it is written this way
- **It starts from the negatives.** The 14B hijack, the failed real-data graph result and the thin prior-art
  check are the places where more work changes the conclusions.
- **It puts the biggest unknown first.** Whether the agent layer can be hardened, and what the LLM judge
  really does, matters more than adding features.
- **It allows deleting claims.** If the graph detector cannot beat a random forest on real data, the honest
  outcome is to say so.
- **It keeps the safety rules.** Approvals, sandboxing and no secrets carry over unchanged.
