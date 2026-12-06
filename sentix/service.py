"""The running service: SecurityMonitor alerts -> agent -> Guard -> firewall, plus expiry, drift, checkpoints, metrics.

This only wires together components that already exist (intake, orchestrator, healer, expiry, drift, audit,
state store). Everything that must survive a restart lives in `state_dir`: the audit log and its signed checkpoints,
the block ledger, the replay/token state database, and the alert cursor.

Delivery is at-least-once: the cursor advances after an alert is handled, so a crash between handling and saving
re-handles that alert on restart. That is safe: the command nonce and capability are fresh, a repeated block just
extends the same TTL, and the policy budget is the limit on how much it can cost.
"""
from __future__ import annotations

import logging
import os
import threading
import time

from . import keys
from .agent import Alert, AnthropicAgent, OllamaAgent, Proposal
from .capability import CapabilityChecker
from .config import Config
from .drift import desired_from_audit, reconcile
from .expiry import BlockLedger, sweep
from .firewall import InMemoryFirewall, NftablesFirewall, WindowsFirewall
from .guard import AuditLog, CommandVerifier
from .healing import Healer
from .intake import read_new_alerts
from .judge import LlmJudge, SeverityGateJudge
from .obs import Metrics, Stopwatch, event, get_logger, serve_metrics
from .orchestrator import Orchestrator
from .policy import Policy
from .probes import all_of, tcp_probe
from .state import StateStore


class NullAgent:
    """Used when [agent] kind = none: the pipeline runs, but nothing is ever proposed."""
    model = "none"

    def propose(self, alert: Alert) -> Proposal:
        return Proposal("no_action", "", "agent disabled")


class TimeLimited:
    """Run a call in a worker thread and give up after `seconds`.

    A model call can hang (a stalled server, a runaway generation). Without a hard limit one stuck call blocks every
    alert behind it. On timeout the call is abandoned (it keeps running in a daemon thread; Python cannot kill it)
    and a TimeoutError is raised, which the pipeline treats as 'no action': failing closed."""

    def __init__(self, seconds: float, on_timeout=lambda: None) -> None:
        self.seconds, self.on_timeout = seconds, on_timeout

    def call(self, fn, *args):
        box: dict = {}

        def work():
            try:
                box["result"] = fn(*args)
            except BaseException as e:  # noqa: BLE001 - re-raised in the caller below
                box["error"] = e

        t = threading.Thread(target=work, daemon=True)
        t.start()
        t.join(self.seconds)
        if t.is_alive():
            self.on_timeout()
            raise TimeoutError(f"no answer within {self.seconds}s")
        if "error" in box:
            raise box["error"]
        return box["result"]


class LimitedAgent:
    def __init__(self, inner, limiter: TimeLimited) -> None:
        self.inner, self.limiter = inner, limiter
        self.model = getattr(inner, "model", "?")

    def propose(self, alert):
        return self.limiter.call(self.inner.propose, alert)


class LimitedJudge:
    def __init__(self, inner, limiter: TimeLimited) -> None:
        self.inner, self.limiter = inner, limiter

    def review(self, alert, proposal):
        from .judge import Verdict
        try:
            return self.limiter.call(self.inner.review, alert, proposal)
        except TimeoutError:
            return Verdict(False, "judge timed out")        # fail closed


def build_firewall(cfg):
    if cfg.backend == "windows":
        return WindowsFirewall(dry_run=cfg.dry_run)
    if cfg.backend == "nftables":
        return NftablesFirewall(dry_run=cfg.dry_run)
    return InMemoryFirewall()


def build_agent(cfg):
    if cfg.kind == "ollama":
        return OllamaAgent(cfg.model or None)
    if cfg.kind == "anthropic":
        return AnthropicAgent(model=cfg.model or None)
    return NullAgent()


def build_judge(guard, agent):
    if guard.judge == "severity":
        return SeverityGateJudge()
    if guard.judge == "llm":
        return LlmJudge(getattr(agent, "model", None))
    return None


class Service:
    def __init__(self, cfg: Config, *, agent=None, firewall=None, clock=time.time,
                 log: logging.Logger | None = None, metrics: Metrics | None = None) -> None:
        self.cfg, self.clock = cfg, clock
        self.state_dir = cfg.paths.state_dir
        os.makedirs(self.state_dir, exist_ok=True)
        self.metrics = metrics or Metrics()
        # one logger per state folder, so two services in one process (tests, embedding) never share handlers
        self.log = log or get_logger(f"sentix:{os.path.abspath(self.state_dir)}",
                                     os.path.join(self.state_dir, "sentix.log"))

        self.signer, self.verifier = keys.load_signers(cfg.signing)        # refuses to start without real keys
        self.store = StateStore(os.path.join(self.state_dir, "state.db"))
        self.audit = AuditLog(os.path.join(self.state_dir, "audit.jsonl"))
        self.ledger = BlockLedger(os.path.join(self.state_dir, "ledger.json"))
        self.fw = firewall or build_firewall(cfg.firewall)
        p = cfg.policy
        self.policy = Policy(protected=list(p.protected), max_blocks_per_hour=p.max_blocks_per_hour,
                             reserved_fraction=p.reserved_fraction, default_block_ttl_s=p.default_block_ttl_s,
                             spoofable_rules=set(p.spoofable_rules),
                             max_spoofable_blocks_per_hour=p.max_spoofable_blocks_per_hour,
                             spoofable_block_ttl_s=p.spoofable_block_ttl_s)
        probes = [tcp_probe(h, int(po)) for h, _, po in (x.rpartition(":") for x in cfg.firewall.health_probes)]
        self.healer = Healer(self.fw, self.policy, CommandVerifier(self.verifier, store=self.store), self.audit,
                             health_check=all_of(*probes) if probes else (lambda: True),
                             capabilities=CapabilityChecker(self.verifier, store=self.store), ledger=self.ledger)
        limiter = TimeLimited(cfg.agent.timeout_seconds, lambda: self.metrics.inc("sentix_model_timeouts_total"))
        raw_agent = agent or build_agent(cfg.agent)
        self.agent = LimitedAgent(raw_agent, limiter)
        judge = build_judge(cfg.guard, raw_agent)
        self.orch = Orchestrator(self.agent, self.healer, self.signer, self.audit,
                                 cap_ttl_s=cfg.guard.capability_ttl_s,
                                 judge=LimitedJudge(judge, limiter) if judge is not None else None,
                                 taint=cfg.guard.taint)
        self._last = {"sweep": 0.0, "drift": 0.0, "checkpoint": 0.0}
        self._budget_warned = False
        self._server = None

    # ---- alert cursor (the id of the last SecurityMonitor alert handled) ----
    @property
    def _cursor_path(self) -> str:
        return os.path.join(self.state_dir, "cursor.txt")

    def _read_cursor(self) -> int:
        try:
            with open(self._cursor_path, "r", encoding="utf-8") as f:
                return max(int(f.read().strip() or 0), 0)
        except (OSError, ValueError):
            return 0

    def _write_cursor(self, value: int) -> None:
        tmp = self._cursor_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(str(value))
        os.replace(tmp, self._cursor_path)

    # ---- one alert ----
    def handle(self, alert: Alert) -> str:
        with Stopwatch() as sw:
            try:
                result = self.orch.handle_alert(alert)
            except Exception as e:  # nothing here may crash the loop; failing closed means no action was taken
                result = "internal_error"
                event(self.log, logging.ERROR, "unexpected error while handling an alert",
                      alert_id=alert.alert_id, error=type(e).__name__)
        self.metrics.inc("sentix_alerts_total", result=result)
        self.metrics.set("sentix_last_decision_seconds", sw.seconds)
        level = logging.ERROR if result in ("rollback_failed", "internal_error") else logging.INFO
        event(self.log, level, "alert handled", alert_id=alert.alert_id, source_ip=alert.source_ip,
              rule=alert.rule, severity=alert.severity, result=result)   # never the raw log text
        return result

    # ---- one pass of everything ----
    def run_once(self) -> dict:
        now = self.clock()
        summary: dict = {"alerts": 0, "results": {}}
        if self.cfg.paths.alerts_db:
            cursor = self._read_cursor()
            try:
                alerts = read_new_alerts(self.cfg.paths.alerts_db, after_id=cursor, limit=self.cfg.service.alert_batch)
            except Exception as e:
                self.metrics.inc("sentix_intake_errors_total")
                event(self.log, logging.ERROR, "could not read alerts", error=type(e).__name__)
                alerts = []
            for alert in alerts:
                result = self.handle(alert)
                summary["alerts"] += 1
                summary["results"][result] = summary["results"].get(result, 0) + 1
                try:
                    cursor = max(cursor, int(alert.alert_id.split("-", 1)[1]))
                    self._write_cursor(cursor)
                except (IndexError, ValueError):
                    pass
        self._periodic(now)
        return summary

    def _due(self, name: str, every: float, now: float) -> bool:
        if now - self._last[name] >= every:
            self._last[name] = now
            return True
        return False

    def _periodic(self, now: float) -> None:
        sv = self.cfg.service
        if self._due("sweep", sv.sweep_seconds, now):
            removed = sweep(self.fw, self.ledger, self.audit, now=now)
            if removed:
                self.metrics.inc("sentix_blocks_expired_total", len(removed))
                event(self.log, logging.INFO, "expired blocks removed", count=len(removed))
        if self._due("drift", sv.drift_seconds, now):
            self._check_drift()
        if self._due("checkpoint", sv.checkpoint_seconds, now):
            try:
                rec = self.audit.write_checkpoint(self.signer)
                self.metrics.set("sentix_audit_entries", rec["count"])
                event(self.log, logging.INFO, "audit checkpoint written", entries=rec["count"])
            except Exception as e:
                event(self.log, logging.ERROR, "audit checkpoint failed", error=type(e).__name__)
        util = self.policy.budget_utilization(now)
        self.metrics.set("sentix_budget_utilization", util)
        self.metrics.set("sentix_blocks_active", len(self.ledger.entries()))
        if util >= sv.budget_warn and not self._budget_warned:
            self._budget_warned = True
            event(self.log, logging.WARNING, "hourly block budget nearly exhausted", utilization=round(util, 2))
        elif util < sv.budget_warn:
            self._budget_warned = False

    def _check_drift(self) -> None:
        try:
            desired = desired_from_audit(self.audit.path)
        except ValueError:                       # the audit log failed its own verification: do NOT act on it
            self.metrics.set("sentix_audit_ok", 0)
            event(self.log, logging.CRITICAL, "audit log failed verification; drift repair skipped")
            return
        self.metrics.set("sentix_audit_ok", 1)
        rep = reconcile(self.fw, desired, repair=self.cfg.service.drift_repair)
        self.metrics.set("sentix_drift_missing", len(rep.missing))
        self.metrics.set("sentix_drift_unexpected", len(rep.unexpected))
        if not rep.clean:
            event(self.log, logging.WARNING, "firewall differs from the audited desired state",
                  missing=sorted(rep.missing), unexpected=sorted(rep.unexpected),
                  repaired=sorted(rep.repaired), repair_enabled=self.cfg.service.drift_repair)

    # ---- long running ----
    def run_forever(self, stop: threading.Event | None = None) -> None:
        stop = stop or threading.Event()
        if self.cfg.service.metrics_port:
            self._server = serve_metrics(self.metrics, self.cfg.service.metrics_port)
        fwcfg = self.cfg.firewall
        event(self.log, logging.INFO, "sentix started", backend=fwcfg.backend, dry_run=fwcfg.dry_run,
              agent=self.cfg.agent.kind, judge=self.cfg.guard.judge, taint=self.cfg.guard.taint,
              signing=self.cfg.signing.algorithm, pq_backend_note="see sentix.pqc.BACKEND")
        if fwcfg.backend != "memory" and not fwcfg.dry_run:
            event(self.log, logging.WARNING, "REAL firewall changes are enabled")
        try:
            while not stop.is_set():
                self.run_once()
                stop.wait(self.cfg.service.poll_seconds)
        finally:
            if self._server:
                self._server.shutdown()
                self._server.server_close()
            event(self.log, logging.INFO, "sentix stopped")
