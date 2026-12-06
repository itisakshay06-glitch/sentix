# Operating Sentix

Short runbook for running the service. Everything here is implemented and tested; the one thing that is **not**
verified is the Linux `nftables` backend against a real kernel (see "What is and is not verified").

## 1. First start

```powershell
python -m sentix keygen --out keys                 # creates keys\orchestrator.key and .pub; never overwrites
copy sentix.example.toml sentix.toml               # then edit: alerts_db, protected ranges, backend
python -m sentix check-config sentix.toml          # validates, and lists anything risky ("note: ...")
python -m sentix run sentix.toml --once            # one pass: handle pending alerts, then exit
python -m sentix run sentix.toml                   # run until Ctrl-C / SIGTERM
```

The defaults are deliberately safe: **in-memory firewall, dry-run, no agent, taint check and severity judge on**.
Nothing real is blocked until you set `[firewall] backend` to `windows` or `nftables` **and** `dry_run = false`.
Do that only after testing in a disposable VM (Windows Sandbox: `sandbox/`).

## 2. What runs

Each pass: read new alerts from SecurityMonitor's database (read-only) -> agent proposes -> taint check -> judge ->
signed command + capability token -> policy (budget, protected ranges) -> firewall -> verify and roll back on
failure -> audit log. Then, on timers: remove expired blocks, compare the firewall with the audited desired state
(drift), write a signed audit checkpoint, update metrics.

## 3. Keys

* `keygen` makes an ML-DSA-65 key pair (or `--algorithm hmac-sha256`, which is symmetric: whoever can verify can also
  forge). The secret is stored in `keys\orchestrator.key`: keep that folder readable only by the service account
  (Windows ignores POSIX modes, so use the folder's ACL). The secret is never printed or logged.
* A key made with one PQ backend is refused under another (the error says so): regenerate or set `SENTIX_PQ_BACKEND`.
* There are **no built-in keys**: the service refuses to start without real ones.
* Rotation today = generate a new pair, point the config at it, restart. In-flight tokens expire within minutes
  (`guard.capability_ttl_s`). Automated rotation and separate orchestrator/executor processes are **not built**.

## 4. What to watch

Logs: `state\sentix.log`, one JSON object per line. The raw alert text (attacker-controlled) is **never** logged.
Metrics (set `[service] metrics_port`; served on 127.0.0.1 only at `/metrics`):

| Metric | Meaning | Act when |
|---|---|---|
| `sentix_alerts_total{result=...}` | outcome per alert: applied, rejected, taint_blocked, judge_denied, no_action, agent_error, rolled_back, rollback_failed, internal_error | `rollback_failed` or `internal_error` ever > 0 |
| `sentix_budget_utilization` | share of the hourly block budget used | >= `budget_warn` (also logged once): a flood may be starving real alerts |
| `sentix_model_timeouts_total` | model calls abandoned after `agent.timeout_seconds` | rising: the model is overloaded or stuck |
| `sentix_audit_ok` | 0 if the audit log failed verification | 0: treat as tampering; drift repair is skipped automatically |
| `sentix_drift_missing/unexpected` | firewall differs from the audited state | non-zero: someone edited sentix rules by hand, or a rule failed to apply |
| `sentix_blocks_active`, `sentix_blocks_expired_total` | live and expired blocks | blocks never expiring = sweep not running |
| `sentix_intake_errors_total` | could not read the alerts database | rising: path, permissions or a locked DB |

`python -m sentix status sentix.toml` prints the alert cursor, active blocks, and whether the audit chain and its
signed checkpoints verify. It exits non-zero if they do not.

## 4b. Audit checkpoints

`checkpoint_seconds` writes signed checkpoints to `state\audit.jsonl.ckpt`. They detect truncation or rewriting of
everything they cover, **but only if the .ckpt file is out of an attacker's reach**: copy it off the machine
regularly. Entries after the latest checkpoint are not covered.

## 5. Failure behaviour (all fail closed: no action is taken)

| Situation | What happens |
|---|---|
| Agent or judge does not answer within `agent.timeout_seconds` | call abandoned, alert recorded as `agent_error`, pipeline continues |
| Alerts database missing or locked | counted in `sentix_intake_errors_total`, retried next poll |
| Firewall change fails or breaks a health probe | rolled back; `rollback_failed` if the undo also fails (alert a human) |
| Audit log fails verification | drift repair is skipped; `sentix_audit_ok` = 0 |
| State store (replay/token database) unavailable | commands and tokens are refused |
| Unexpected exception | contained; counted as `internal_error`; the alert is not retried forever |
| Service crashes mid-alert | that alert may be handled again on restart; nonces and tokens are fresh, a repeated block just extends the same TTL |

## 6. What is and is not verified

* **Verified:** the Windows `netsh` backend in a disposable VM (14/14), the whole service in tests (299), and a real
  end-to-end run with a local model (see `docs/WRITEUP.md`).
* **NOT verified:** the Linux `nftables` backend ran in dry-run and against sample `nft -j` output only, **never on a
  real Linux kernel**. Test it in a VM or container before trusting it.
* **Not built:** key rotation automation, separate orchestrator/executor processes, a packaged installer or Windows
  service wrapper, high availability (one instance only: two instances would double-handle alerts).
