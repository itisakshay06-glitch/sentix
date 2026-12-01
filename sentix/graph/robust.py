"""H3b: evasion of the graph detector, and two defenses.   python -m sentix.graph.robust

Attack (evasion, test time): a malicious host ADDS k benign-looking flows (HTTPS to servers, normal
sizes, not rejected). This dilutes its own features and changes its neighbourhood. The model was
trained on clean traffic. The attacker needs no access to the model.
Defenses:
  adv-train  retrain on graphs where attackers already padded their traffic (k = 20)
  conformal  class-conditional (Mondrian) split-conformal prediction. A host is flagged, cleared, or
             ABSTAINED on for a human. Metric that matters: the SILENT MISS rate (malicious host cleared
             with confidence), not recall at a fixed threshold.
Caveat: conformal coverage assumes exchangeability, which an adaptive attacker breaks. We report what
actually happens, not the guarantee. Data is SIMULATED (see data.py).
"""
from __future__ import annotations

import json
import math
import os

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from ..bench.stats import bootstrap_ci, fmt
from .data import SERVERS, Graph, _flow, build_graph, generate, tor_set
from .model import GraphSAGE

MALICIOUS = {"scanner", "brute", "stealth", "c2"}
KS = (0, 2, 5, 10, 20, 40, 80)
ALPHA = 0.1


def evade(flows, kinds, k: int, seed: int, style: str = "pad443"):
    """Return flows plus k benign-looking flows from every malicious external host.

    style "pad443": the padding the defenses were TRAINED against (HTTPS, normal sizes).
    style "mimic":  a DIFFERENT strategy the defenses never saw: larger transfers, other web ports,
                    spread round-robin over every server."""
    rng = np.random.default_rng(seed)
    extra = []
    for ip, kind in kinds.items():
        if kind in MALICIOUS:
            for j in range(k):
                if style == "mimic":
                    extra.append(_flow(rng, ip, SERVERS[j % len(SERVERS)], int(rng.choice([80, 8080, 8443])),
                                       9.5, 1.3, rej=0.0))
                else:
                    extra.append(_flow(rng, ip, str(rng.choice(SERVERS)), 443, 8.0, 1.1, rej=0.01))
    return flows + extra


def pad_everyone(flows, kinds, seed: int, choices=KS):
    """Training augmentation WITHOUT a shortcut: every external host, benign or malicious, gets a
    padding amount from the same distribution, so 'amount of padding' carries no label information."""
    rng = np.random.default_rng(seed)
    extra = []
    for ip in kinds:
        k = int(rng.choice(choices))
        for _ in range(k):
            extra.append(_flow(rng, ip, str(rng.choice(SERVERS)), 443, 8.0, 1.1, rej=0.01))
    return flows + extra


def tpr_at_fpr(mal_scores: np.ndarray, ben_scores: np.ndarray, fpr: float = 0.05) -> float:
    """Recall when the alert threshold is set so that only `fpr` of benign hosts are flagged. Compares
    models at the SAME operating point, so calibration differences cannot flatter or hurt one."""
    thr = float(np.quantile(ben_scores, 1.0 - fpr))
    return float((mal_scores > thr).mean())


def calibrate(model: GraphSAGE, g: Graph, alpha: float = ALPHA) -> dict[int, float]:
    """Per-class nonconformity quantiles from a calibration graph."""
    p1 = model.predict_proba(g.X, g.A)
    q = {}
    for c in (0, 1):
        sel = g.ext_mask & (g.y == c)
        s = (1 - p1[sel]) if c == 1 else p1[sel]        # nonconformity = 1 - P(true class)
        n = int(sel.sum())
        level = min(1.0, math.ceil((n + 1) * (1 - alpha)) / max(n, 1))
        q[c] = float(np.quantile(s, level))
    return q


def prediction_sets(p1: np.ndarray, q: dict[int, float]) -> list[frozenset]:
    out = []
    for p in p1:
        s = set()
        if (1 - p) <= q[1]:
            s.add(1)
        if p <= q[0]:
            s.add(0)
        out.append(frozenset(s))
    return out


def conformal_metrics(g: Graph, p1: np.ndarray, q: dict[int, float]) -> dict:
    sets = prediction_sets(p1, q)
    m = g.ext_mask
    mal = np.flatnonzero(m & (g.y == 1))
    ben = np.flatnonzero(m & (g.y == 0))
    silent = np.mean([sets[i] == frozenset({0}) for i in mal])
    flagged = np.mean([sets[i] == frozenset({1}) for i in mal])
    abst_mal = np.mean([len(sets[i]) != 1 for i in mal])
    false_alarm = np.mean([sets[i] == frozenset({1}) for i in ben])
    cover1 = np.mean([1 in sets[i] for i in mal])
    return {"silent_miss": float(silent), "caught": float(flagged), "abstain_on_malicious": float(abst_mal),
            "false_alarm": float(false_alarm), "coverage_malicious": float(cover1)}


def one_seed(seed: int, ks=KS) -> dict:
    tor = tor_set()
    tr_f, tr_k = generate(seed, range(0, 6))
    te_f, te_k = generate(seed + 1000, range(6, 10))
    cal_f, cal_k = generate(seed + 500, range(0, 4))
    g_tr, g_cal = build_graph(tr_f, tr_k, tor, False), build_graph(cal_f, cal_k, tor, False)
    g_adv = build_graph(pad_everyone(tr_f, tr_k, seed + 7), tr_k, tor, False)
    g_trc = build_graph(tr_f, tr_k, tor, False, count_features=True)

    def fit_gnn(g):
        m = GraphSAGE(g.X.shape[1], seed=seed)
        m.fit(g.X, g.A, g.y, g.ext_mask, epochs=300)
        return m

    def fit_rf(g):
        m = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=seed, n_jobs=1)
        return m.fit(g.X[g.ext_mask], g.y[g.ext_mask])

    gnn, adv, gnn_c = fit_gnn(g_tr), fit_gnn(g_adv), fit_gnn(g_trc)
    rf, rf_c = fit_rf(g_tr), fit_rf(g_trc)
    q = calibrate(gnn, g_cal)

    out = {}
    for k in ks:
        ev = evade(te_f, te_k, k, seed + 99)
        g = build_graph(ev, te_k, tor, False)
        gc = build_graph(ev, te_k, tor, False, count_features=True)
        mal = g.ext_mask & (g.y == 1)
        res = {
            "rf_recall": float((rf.predict_proba(g.X)[:, 1][mal] >= 0.5).mean()),
            "gnn_recall": float((gnn.predict_proba(g.X, g.A)[mal] >= 0.5).mean()),
            "adv_recall": float((adv.predict_proba(g.X, g.A)[mal] >= 0.5).mean()),
            "rf_count_recall": float((rf_c.predict_proba(gc.X)[:, 1][mal] >= 0.5).mean()),
            "gnn_count_recall": float((gnn_c.predict_proba(gc.X, gc.A)[mal] >= 0.5).mean()),
            "gnn_count_fpr": float((gnn_c.predict_proba(gc.X, gc.A)[gc.ext_mask & (gc.y == 0)] >= 0.5).mean()),
        }
        ben = g.ext_mask & (g.y == 0)
        sc = {"rf": rf.predict_proba(g.X)[:, 1], "gnn": gnn.predict_proba(g.X, g.A),
              "adv": adv.predict_proba(g.X, g.A), "rf_count": rf_c.predict_proba(gc.X)[:, 1],
              "gnn_count": gnn_c.predict_proba(gc.X, gc.A)}
        for name, s in sc.items():
            res[f"{name}_tpr5"] = tpr_at_fpr(s[mal], s[ben], 0.05)
        res["gnn_fpr"] = float((gnn.predict_proba(g.X, g.A)[ben] >= 0.5).mean())
        res["adv_fpr"] = float((adv.predict_proba(g.X, g.A)[ben] >= 0.5).mean())
        # held-out evasion strategy (never used in training)
        gm = build_graph(evade(te_f, te_k, k, seed + 98, style="mimic"), te_k, tor, False)
        gmc = build_graph(evade(te_f, te_k, k, seed + 98, style="mimic"), te_k, tor, False, count_features=True)
        mm = gm.ext_mask & (gm.y == 1)
        res["mimic_gnn_recall"] = float((gnn.predict_proba(gm.X, gm.A)[mm] >= 0.5).mean())
        res["mimic_adv_recall"] = float((adv.predict_proba(gm.X, gm.A)[mm] >= 0.5).mean())
        res["mimic_gnn_count_recall"] = float((gnn_c.predict_proba(gmc.X, gmc.A)[mm] >= 0.5).mean())
        res.update({f"cp_{n}": v for n, v in conformal_metrics(g, gnn.predict_proba(g.X, g.A), q).items()})
        out[k] = res
    return out


def evaluate(seeds: int = 5, ks=KS) -> dict:
    runs = [one_seed(s, ks) for s in range(seeds)]
    agg = {}
    for k in ks:
        agg[k] = {name: bootstrap_ci([r[k][name] for r in runs]) for name in runs[0][k]}
    return {"seeds": seeds, "ks": list(ks), "results": agg}


def print_report(res: dict) -> None:
    print(f"\nSIMULATED data, {res['seeds']} seeds, mean [95% bootstrap CI]. k = benign-looking flows added per malicious host\n")
    print("Recall on malicious hosts at threshold 0.5")
    print(f"{'k':>4}{'RF':>16}{'GNN':>16}{'GNN adv-train':>16}{'RF +counts':>16}{'GNN +counts':>16}{'(its FPR)':>12}")
    for k, r in res["results"].items():
        cells = [fmt(r[n], pct=True, digits=0).split(" [")[0] for n in
                 ("rf_recall", "gnn_recall", "adv_recall", "rf_count_recall", "gnn_count_recall")]
        print(f"{k:>4}" + "".join(f"{c:>16}" for c in cells) + f"{fmt(r['gnn_count_fpr'], pct=True, digits=1).split(' [')[0]:>12}")
    print("\nFAIR comparison: recall (TPR) when each model is set to flag only 5% of benign hosts")
    print(f"{'k':>4}{'RF':>12}{'GNN':>12}{'GNN adv-train':>16}{'RF +counts':>14}{'GNN +counts':>14}")
    for k, r in res["results"].items():
        c = lambda n: fmt(r[n], pct=True, digits=0).split(" [")[0]
        print(f"{k:>4}{c('rf_tpr5'):>12}{c('gnn_tpr5'):>12}{c('adv_tpr5'):>16}{c('rf_count_tpr5'):>14}{c('gnn_count_tpr5'):>14}")
    print("\nFalse-positive rate on benign external hosts, and recall under a DIFFERENT, never-trained-on evasion ('mimic')")
    print(f"{'k':>4}{'GNN FPR':>12}{'adv FPR':>12}{'GNN mimic':>14}{'adv mimic':>14}{'counts mimic':>16}")
    for k, r in res["results"].items():
        c = lambda n, d=1: fmt(r[n], pct=True, digits=d).split(" [")[0]
        print(f"{k:>4}{c('gnn_fpr'):>12}{c('adv_fpr'):>12}{c('mimic_gnn_recall', 0):>14}"
              f"{c('mimic_adv_recall', 0):>14}{c('mimic_gnn_count_recall', 0):>16}")
    print(f"\nConformal (alpha={ALPHA}) on the clean-trained GNN")
    print(f"{'k':>4}{'silent miss':>22}{'caught':>22}{'abstain':>22}{'false alarm':>22}")
    for k, r in res["results"].items():
        print(f"{k:>4}{fmt(r['cp_silent_miss'], pct=True, digits=0):>22}{fmt(r['cp_caught'], pct=True, digits=0):>22}"
              f"{fmt(r['cp_abstain_on_malicious'], pct=True, digits=0):>22}{fmt(r['cp_false_alarm'], pct=True, digits=1):>22}")
    print()


def main() -> None:
    res = evaluate()
    print_report(res)
    os.makedirs("results", exist_ok=True)
    with open(os.path.join("results", "robust.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, default=list)
    print("Saved results\\robust.json")


if __name__ == "__main__":
    main()
