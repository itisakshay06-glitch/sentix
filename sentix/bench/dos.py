"""H3a: response-induced denial of service. How much damage can an attacker do by making the
DEFENDER block innocents, and does it stop the defender from blocking the real attackers?

    python -m sentix.bench.dos

Scenario (one hour, simulated clock, REAL `Policy` code):
  * An attacker forges S different source addresses in a UDP flood, all at the start (worst case for a
    budget). Each forged source becomes a critical alert for an innocent host.
  * Meanwhile 5 REAL attackers run completed-handshake brute force (not spoofable), alerts spread over the hour.
Defenses (each adds one idea):
  naive    no budget, 24 h blocks            (what a first prototype does)
  budget   20 blocks/hour, 1 h blocks        (the original Sentix)
  reserve  + half the budget kept for high/critical alerts
  bounded  + spoofable rules get 3 blocks/hour and 5-minute blocks (current Sentix)
Metrics: innocents blocked, innocent outage hours (block durations summed), real attackers blocked.
SIMULATION: it models alert arrival, not a real network.
"""
from __future__ import annotations

import json
import os

import numpy as np

from ..policy import AlertContext, Policy, PolicyViolation
from .stats import bootstrap_ci, fmt

FLOODS = (10, 50, 200, 1000)
REAL_ATTACKERS = 5
DEFENSES = ("naive", "budget", "reserve", "bounded")


def make_policy(name: str) -> Policy:
    if name == "naive":
        return Policy(max_blocks_per_hour=10 ** 9, reserved_fraction=0.0, spoofable_rules=set(),
                      default_block_ttl_s=24 * 3600.0)
    if name == "budget":
        return Policy(max_blocks_per_hour=20, reserved_fraction=0.0, spoofable_rules=set(),
                      default_block_ttl_s=3600.0)
    if name == "reserve":
        return Policy(max_blocks_per_hour=20, reserved_fraction=0.5, spoofable_rules=set(),
                      default_block_ttl_s=3600.0)
    if name == "bounded":
        return Policy()   # the shipped defaults
    raise ValueError(name)


def one_run(defense: str, flood: int, seed: int) -> dict:
    rng = np.random.default_rng(seed)
    pol = make_policy(defense)
    events = [(float(rng.uniform(0, 60)), "udp_flood", f"198.18.{i // 250}.{i % 250 + 1}", True)
              for i in range(flood)]
    events += [(float(rng.uniform(60, 3600)), "brute_force", f"203.0.113.{i + 1}", False)
               for i in range(REAL_ATTACKERS)]
    events.sort()
    innocents = outage = real = 0
    for t, rule, ip, is_forged in events:
        ctx = AlertContext(rule, "critical")
        try:
            pol.check("block_ip", ip, now=t, ctx=ctx)
        except PolicyViolation:
            continue
        if is_forged:
            innocents += 1
            outage += pol.block_ttl_s(ctx) / 3600.0
        else:
            real += 1
    return {"innocents": innocents, "outage_h": outage, "real_pct": real / REAL_ATTACKERS}


def evaluate(seeds: int = 30) -> dict:
    out: dict = {"seeds": seeds, "real_attackers": REAL_ATTACKERS, "results": {}}
    for flood in FLOODS:
        out["results"][flood] = {}
        for d in DEFENSES:
            runs = [one_run(d, flood, s) for s in range(seeds)]
            out["results"][flood][d] = {k: bootstrap_ci([r[k] for r in runs]) for k in ("innocents", "outage_h", "real_pct")}
    return out


def print_report(res: dict) -> None:
    print(f"\nSIMULATION, {res['seeds']} seeds, mean [95% bootstrap CI]; real attackers per run: {res['real_attackers']}\n")
    for flood, by in res["results"].items():
        print(f"-- forged flood of {flood} source addresses --")
        print(f"{'defense':9}{'innocents blocked':>26}{'innocent outage (h)':>26}{'real attackers blocked':>28}")
        for d in DEFENSES:
            r = by[d]
            print(f"{d:9}{fmt(r['innocents']):>26}{fmt(r['outage_h']):>26}{fmt(r['real_pct'], pct=True, digits=0):>28}")
        print()


def main() -> None:
    res = evaluate()
    print_report(res)
    os.makedirs("results", exist_ok=True)
    with open(os.path.join("results", "dos.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, default=list)
    print("Saved results\\dos.json")


if __name__ == "__main__":
    main()
