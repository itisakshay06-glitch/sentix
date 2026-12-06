"""Command line:  python -m sentix <command>

  keygen        create the orchestrator signing keys (never overwrites, never prints a secret)
  check-config  validate a config file and report anything risky
  run           start the service (--once: one pass, then exit)
  status        show audit, blocks, cursor and metrics for a state folder
  checkpoint    write a signed audit checkpoint now
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading

from . import config, keys
from .config import ConfigError


def _load(path: str) -> config.Config:
    return config.load(path)


def cmd_keygen(args) -> int:
    secret = os.path.join(args.out, "orchestrator.key")
    public = os.path.join(args.out, "orchestrator.pub")
    try:
        info = keys.keygen(secret, public, args.algorithm)
    except FileExistsError:
        print(f"refusing to overwrite an existing key in {args.out}", file=sys.stderr)
        return 2
    print(json.dumps(info, indent=2))
    print("Keep the secret key where only the service account can read it. It is never printed or logged.")
    return 0


def warnings_for(cfg: config.Config) -> list[str]:
    out = []
    fw = cfg.firewall
    if fw.backend != "memory" and not fw.dry_run:
        out.append("REAL firewall changes are enabled (dry_run = false): test in a disposable VM first")
    if fw.backend == "memory":
        out.append("backend = memory: nothing real will be blocked (fine for trials)")
    if cfg.agent.kind == "none":
        out.append("agent kind = none: alerts are processed but no action is ever proposed")
    if cfg.signing.algorithm == "hmac-sha256":
        out.append("hmac-sha256 is symmetric: whoever can verify commands can also forge them; prefer ml-dsa-65")
    if not cfg.guard.taint:
        out.append("taint check is off")
    if cfg.guard.judge == "none":
        out.append("no judge: a hijacked agent can over-block the correct IP on a low-severity alert")
    if not cfg.paths.alerts_db:
        out.append("paths.alerts_db is empty: no alerts will be read")
    elif not os.path.exists(cfg.paths.alerts_db):
        out.append(f"alerts database not found yet: {cfg.paths.alerts_db}")
    if not os.path.exists(cfg.signing.secret_key_file):
        out.append("signing key not found: run `python -m sentix keygen` first")
    if cfg.service.drift_repair:
        out.append("drift_repair is on: unexpected sentix rules will be removed automatically")
    return out


def cmd_check(args) -> int:
    try:
        cfg = _load(args.config)
    except ConfigError as e:
        print(f"INVALID: {e}", file=sys.stderr)
        return 2
    print("config OK")
    for w in warnings_for(cfg):
        print(f"  note: {w}")
    return 0


def cmd_run(args) -> int:
    try:
        cfg = _load(args.config)
        from .service import Service
        svc = Service(cfg)
    except ConfigError as e:
        print(f"cannot start: {e}", file=sys.stderr)
        return 2
    if args.once:
        print(json.dumps(svc.run_once()))
        return 0
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: stop.set())
        except (ValueError, OSError):
            pass
    svc.run_forever(stop)
    return 0


def cmd_status(args) -> int:
    from .expiry import BlockLedger
    from .guard import AuditLog
    try:
        cfg = _load(args.config)
        _, verifier = keys.load_signers(cfg.signing)
    except ConfigError as e:
        print(f"cannot read status: {e}", file=sys.stderr)
        return 2
    sd = cfg.paths.state_dir
    audit_path = os.path.join(sd, "audit.jsonl")
    try:
        with open(os.path.join(sd, "cursor.txt"), encoding="utf-8") as f:
            cursor = int(f.read().strip() or 0)
    except (OSError, ValueError):
        cursor = 0
    entries = BlockLedger(os.path.join(sd, "ledger.json")).entries()
    report = {
        "state_dir": sd,
        "alert_cursor": cursor,
        "audit_chain_ok": AuditLog(audit_path).verify(),
        "audit_with_checkpoints_ok": AuditLog.verify_with_checkpoint(audit_path, verifier),
        "active_blocks": len(entries),
        "blocks": sorted(entries),
    }
    print(json.dumps(report, indent=2))
    return 0 if report["audit_chain_ok"] and report["audit_with_checkpoints_ok"] else 1


def cmd_checkpoint(args) -> int:
    from .guard import AuditLog
    try:
        cfg = _load(args.config)
        signer, _ = keys.load_signers(cfg.signing)
    except ConfigError as e:
        print(f"cannot checkpoint: {e}", file=sys.stderr)
        return 2
    rec = AuditLog(os.path.join(cfg.paths.state_dir, "audit.jsonl")).write_checkpoint(signer)
    print(json.dumps({"entries": rec["count"], "head": rec["head"][:16] + "..."}))
    print("Copy the .ckpt file off this machine so an attacker with disk access cannot rewrite it too.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m sentix", description="Secured agent for firewall response")
    sub = p.add_subparsers(dest="command", required=True)
    k = sub.add_parser("keygen", help="create signing keys")
    k.add_argument("--out", default="keys")
    k.add_argument("--algorithm", default="ml-dsa-65", choices=("ml-dsa-65", "hmac-sha256"))
    k.set_defaults(fn=cmd_keygen)
    for name, fn, help_ in (("check-config", cmd_check, "validate a config file"),
                            ("run", cmd_run, "start the service"),
                            ("status", cmd_status, "show audit, blocks and cursor"),
                            ("checkpoint", cmd_checkpoint, "write a signed audit checkpoint")):
        s = sub.add_parser(name, help=help_)
        s.add_argument("config")
        if name == "run":
            s.add_argument("--once", action="store_true", help="process pending alerts once, then exit")
        s.set_defaults(fn=fn)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.fn(args)
