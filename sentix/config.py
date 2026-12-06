"""Configuration: one TOML or JSON file, strictly validated.

A security tool must refuse a config it does not fully understand: an unknown or misspelled key (for example
`protected_ranges` instead of `protected`) would otherwise be ignored silently and leave a protection off.
Defaults are the safe ones: in-memory firewall, dry-run, taint check and severity judge on, no agent.
"""
from __future__ import annotations

import dataclasses
import ipaddress
import json
import os
from dataclasses import dataclass, field


class ConfigError(ValueError):
    pass


@dataclass
class Paths:
    state_dir: str = "state"        # audit log, ledger, state database, cursor, checkpoints
    alerts_db: str = ""             # SecurityMonitor's SQLite file (opened read-only)


@dataclass
class Signing:
    algorithm: str = "ml-dsa-65"    # "ml-dsa-65" (asymmetric, recommended) or "hmac-sha256" (symmetric)
    secret_key_file: str = "keys/orchestrator.key"
    public_key_file: str = "keys/orchestrator.pub"


@dataclass
class FirewallCfg:
    backend: str = "memory"         # "memory" | "windows" | "nftables"
    dry_run: bool = True            # real firewall changes need an explicit dry_run = false
    health_probes: list = field(default_factory=list)   # "host:port" TCP checks that must still pass after a block


@dataclass
class PolicyCfg:
    protected: list = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    max_blocks_per_hour: int = 20
    reserved_fraction: float = 0.5
    default_block_ttl_s: float = 3600.0
    spoofable_rules: list = field(default_factory=lambda: [
        "udp_flood", "icmp_flood", "syn_flood", "dns_amplification", "ntp_amplification", "port_scan_syn"])
    max_spoofable_blocks_per_hour: int = 3
    spoofable_block_ttl_s: float = 300.0


@dataclass
class AgentCfg:
    kind: str = "none"              # "none" | "ollama" | "anthropic"; "none" never proposes an action
    model: str = ""                 # empty = the agent's own default
    timeout_seconds: float = 90.0   # hard limit per agent/judge call; a slow or stuck model must not stall the pipeline


@dataclass
class GuardCfg:
    taint: bool = True
    judge: str = "severity"         # "none" | "severity" | "llm"
    capability_ttl_s: float = 300.0


@dataclass
class ServiceCfg:
    poll_seconds: float = 5.0
    sweep_seconds: float = 30.0
    drift_seconds: float = 300.0
    drift_repair: bool = False      # report drift by default; repairing a live firewall must be opted into
    checkpoint_seconds: float = 3600.0
    metrics_port: int = 0           # 0 = no metrics endpoint; otherwise served on 127.0.0.1
    budget_warn: float = 0.8        # warn when this fraction of the hourly block budget is used
    alert_batch: int = 50


@dataclass
class Config:
    paths: Paths = field(default_factory=Paths)
    signing: Signing = field(default_factory=Signing)
    firewall: FirewallCfg = field(default_factory=FirewallCfg)
    policy: PolicyCfg = field(default_factory=PolicyCfg)
    agent: AgentCfg = field(default_factory=AgentCfg)
    guard: GuardCfg = field(default_factory=GuardCfg)
    service: ServiceCfg = field(default_factory=ServiceCfg)


def _build(cls, data: dict, where: str):
    if not isinstance(data, dict):
        raise ConfigError(f"[{where}] must be a table")
    known = {f.name: f for f in dataclasses.fields(cls)}
    unknown = sorted(set(data) - set(known))
    if unknown:
        raise ConfigError(f"[{where}] unknown key(s): {', '.join(unknown)} (allowed: {', '.join(sorted(known))})")
    obj = cls()
    for name, value in data.items():
        default = getattr(obj, name)
        if isinstance(default, bool):
            if not isinstance(value, bool):
                raise ConfigError(f"[{where}] {name} must be true or false")
        elif isinstance(default, int):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ConfigError(f"[{where}] {name} must be a whole number")
        elif isinstance(default, float):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ConfigError(f"[{where}] {name} must be a number")
            value = float(value)
        elif isinstance(default, str):
            if not isinstance(value, str):
                raise ConfigError(f"[{where}] {name} must be text")
        elif isinstance(default, list):
            if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
                raise ConfigError(f"[{where}] {name} must be a list of text values")
        setattr(obj, name, value)
    return obj


def _validate(c: Config) -> None:
    def need(cond: bool, msg: str) -> None:
        if not cond:
            raise ConfigError(msg)

    need(c.signing.algorithm in ("ml-dsa-65", "hmac-sha256"), "[signing] algorithm must be ml-dsa-65 or hmac-sha256")
    need(c.firewall.backend in ("memory", "windows", "nftables"), "[firewall] backend must be memory, windows or nftables")
    if c.firewall.backend == "windows":
        need(os.name == "nt", "[firewall] backend 'windows' is only available on Windows")
    if c.firewall.backend == "nftables":
        need(os.name != "nt", "[firewall] backend 'nftables' is only available on Linux")
    for probe in c.firewall.health_probes:
        host, _, port = probe.rpartition(":")
        need(bool(host) and port.isdigit() and 0 < int(port) < 65536,
             f"[firewall] health_probes: {probe!r} must look like host:port")
    need(c.agent.kind in ("none", "ollama", "anthropic"), "[agent] kind must be none, ollama or anthropic")
    need(0 < c.agent.timeout_seconds <= 600, "[agent] timeout_seconds must be in (0, 600]")
    need(c.guard.judge in ("none", "severity", "llm"), "[guard] judge must be none, severity or llm")
    need(c.guard.judge != "llm" or c.agent.kind == "ollama", "[guard] judge = llm needs [agent] kind = ollama")
    for net in c.policy.protected:
        try:
            ipaddress.ip_network(net, strict=False)
        except ValueError as e:
            raise ConfigError(f"[policy] protected: {net!r} is not a network ({e})") from e
    need(c.policy.max_blocks_per_hour >= 1, "[policy] max_blocks_per_hour must be at least 1")
    need(0.0 <= c.policy.reserved_fraction < 1.0, "[policy] reserved_fraction must be in [0, 1)")
    need(0 < c.policy.default_block_ttl_s <= 86400, "[policy] default_block_ttl_s must be in (0, 86400]: blocks cannot be permanent")
    need(0 < c.policy.spoofable_block_ttl_s <= c.policy.default_block_ttl_s, "[policy] spoofable_block_ttl_s must be positive and no longer than default_block_ttl_s")
    need(c.policy.max_spoofable_blocks_per_hour >= 0, "[policy] max_spoofable_blocks_per_hour cannot be negative")
    need(0 < c.guard.capability_ttl_s <= 3600, "[guard] capability_ttl_s must be in (0, 3600]")
    s = c.service
    need(s.poll_seconds > 0 and s.sweep_seconds > 0 and s.drift_seconds > 0 and s.checkpoint_seconds > 0,
         "[service] all *_seconds values must be positive")
    need(0 <= s.metrics_port <= 65535, "[service] metrics_port must be 0-65535")
    need(0.0 < s.budget_warn <= 1.0, "[service] budget_warn must be in (0, 1]")
    need(1 <= s.alert_batch <= 1000, "[service] alert_batch must be 1-1000")
    need(c.paths.state_dir.strip() != "", "[paths] state_dir is required")


def from_dict(data: dict) -> Config:
    if not isinstance(data, dict):
        raise ConfigError("config must be a table")
    sections = {f.name: f for f in dataclasses.fields(Config)}
    unknown = sorted(set(data) - set(sections))
    if unknown:
        raise ConfigError(f"unknown section(s): {', '.join(unknown)} (allowed: {', '.join(sorted(sections))})")
    cfg = Config(**{name: _build(f.default_factory().__class__, data[name], name)
                    for name, f in sections.items() if name in data})
    _validate(cfg)
    return cfg


def load(path: str) -> Config:
    """Load, validate, and resolve relative paths against the config file's folder."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e}") from e
    try:
        # "utf-8-sig" also accepts a leading byte-order mark, which Windows PowerShell and Notepad add on save
        # and which the TOML/JSON parsers otherwise reject with "invalid statement at line 1".
        text = raw.decode("utf-8-sig")
        if path.lower().endswith(".json"):
            data = json.loads(text)
        else:
            import tomllib
            data = tomllib.loads(text)
    except Exception as e:
        raise ConfigError(f"{path} is not valid {'JSON' if path.lower().endswith('.json') else 'TOML'}: {e}") from e
    cfg = from_dict(data)
    base = os.path.dirname(os.path.abspath(path))

    def absolute(p: str) -> str:
        return p if (not p or os.path.isabs(p)) else os.path.join(base, p)

    cfg.paths.state_dir = absolute(cfg.paths.state_dir)
    cfg.paths.alerts_db = absolute(cfg.paths.alerts_db)
    cfg.signing.secret_key_file = absolute(cfg.signing.secret_key_file)
    cfg.signing.public_key_file = absolute(cfg.signing.public_key_file)
    return cfg
