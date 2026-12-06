# Loopholes found by attacking Sentix (H1)

Ranked by impact x ease of exploitation. Each has a reproducing test in `tests/test_loopholes_*.py`
that FAILED before the fix. Status is updated as fixes land.

| # | Loophole | Impact | Ease | Fix | Status |
|---|---|---|---|---|---|
| 1 | **Blocks never expire.** Nothing unblocks a false positive; one bad alert is a permanent outage for that host. | high | trivial | TTL on every block, `sweep()` removes expired rules, audited | **fixed** (`expiry.py`, 8 tests) |
| 2 | **Budget exhaustion.** A flood of low-value alerts uses the whole hourly block budget, so the real attacker's alert is refused. | high | easy | reserve a share of the budget for high/critical alerts | **fixed** (`Policy.reserved_fraction`, 5 tests) |
| 3 | **Response-induced DoS.** Floods with spoofed source IPs make the detector flag innocents; auto-response blocks them. | high | medium | rules whose source can be spoofed get a much smaller budget (3/h) and a 5-minute TTL | **bounded** (5 tests; cannot make a wrong detector right) |
| 4 | **State lost on restart.** Replay nonces and capability use counts are in memory; restarting the service lets old commands and tokens be reused. | high | medium | SQLite-backed store consulted atomically, fails closed | **fixed** (`state.py`, 8 tests) |
| 5 | **Audit log tail truncation and forks.** Deleting the last lines still verifies; two writers fork the chain. | medium-high | easy | cross-process lock + re-read head; signed checkpoints detect truncation and rewriting | **fixed** (8 tests; lost 9/180 entries before). Residual: entries after the latest checkpoint are not covered |
| 6 | **Localized `netsh`.** `list_blocked` parses the English label `Rule Name:`; on other Windows languages drift repair sees nothing. | medium | trivial | block-structure parser, no language-specific label | **fixed** (tests with German, French, Japanese, English) |
| 7 | **IPv6 /64 rotation.** Blocking one /128 is trivially bypassed by moving within the /64. | medium | easy | IPv6 targets block the enclosing /64; widening is refused if it would cover a protected address | **fixed** (6 tests) |

Also found while fixing: the new state store re-set SQLite's WAL mode on every connection, which could raise
`database is locked` under contention. Fixed (WAL set once at creation); the test file passes 8 repeated runs.

## Found but not fixed here (documented as open)

- **Source-IP trust.** If the detector itself is fed forged data, every layer downstream trusts it. Bounds
  (items 1-3) limit the damage; they cannot make a wrong detector right.
- **Orchestrator key.** One signing key is a single point of trust (HMAC is symmetric). The ML-DSA signer
  removes the "verifier can forge" problem but not the single-orchestrator problem.
- **Shared addresses** (CGNAT, corporate proxies, Tor exits) cause collateral damage when blocked. Short TTLs
  reduce it; correct handling needs address-sharing intelligence this repo does not have.
- **Multi-turn and memory-poisoning attacks** on the agent were not tested. The agent here is stateless per alert,
  which removes memory poisoning by construction but would not survive adding memory.

## Found later (8)

| # | Loophole | Impact | Ease | Fix | Status |
|---|---|---|---|---|---|
| 8 | **Fence escape and invisible text.** The untrusted log sat inside `<untrusted_log>` tags that were never escaped, so an attacker could close the fence and forge "trusted" fields; Unicode tag characters could hide instructions from a human reviewer but not from the model. | medium (Guard's capability binding limits the damage) | easy | `sanitize_untrusted`: strip control/format characters, neutralise angle brackets, cap length; trusted fields stripped of newlines | **fixed** (8 tests) |

## Found while building the service (9, 10)

| # | Loophole | Impact | Fix | Status |
|---|---|---|---|---|
| 9 | **A stuck model call stalled the whole pipeline.** In the first real end-to-end run one agent call never returned and every later alert waited behind it (observed: 20 minutes with the model idle). | high (availability) | hard wall-clock limit on every agent and judge call (`agent.timeout_seconds`); a timeout is a failed call, so no action is taken; counted in `sentix_model_timeouts_total` | **fixed** (tests/test_timeouts.py). Root cause of the stall itself not yet explained |
| 10 | **Metric label injection.** A label value containing a newline or quote could add fake series to the metrics output; labels can carry attacker-influenced text. | medium | label values and names are restricted to plain printable characters | **fixed** (caught by a test before release) |
