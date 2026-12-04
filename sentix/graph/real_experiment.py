"""Graph detector on REAL traffic (CTU-13).   python -m sentix.graph.real_experiment <dir with the two files>

Task: in each 60-second window, is this internal host infected (the source of a From-Botnet flow)?
Setups:
  within   train on the first half of the larger capture, test on the second half (time-ordered)
  cross    train on the larger capture, test on a DIFFERENT botnet scenario and different infected hosts
Read the counts: positives are few (a handful of infected hosts), 'Background' flows are unlabelled rather
than confirmed benign, and host-windows from one capture are not independent. Intervals are bootstrap over
test instances (stratified) and are therefore optimistic; seeds only capture model variance.
"""
from __future__ import annotations

import json
import os
import sys

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, roc_auc_score

from ..bench.stats import bootstrap_ci
from .model import GraphSAGE
from .real import graph_from_windows, load_binetflow, windows
from .robust import tpr_at_fpr

BIG = "capture20110818-2.binetflow.2format"     # 3 infected hosts, ~8k botnet flows
SMALL = "capture20110816-2.binetflow.2format"   # 1 infected host, 63 botnet flows
SEEDS = 5


def counts(g) -> dict:
    m = g.ext_mask
    return {"scored_host_windows": int(m.sum()), "positives": int(g.y[m].sum())}


def fit_predict(train, test, seed: int, model: str, count_features: bool) -> np.ndarray:
    if model == "rf":
        rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=seed, n_jobs=1)
        rf.fit(train.X[train.ext_mask], train.y[train.ext_mask])
        return rf.predict_proba(test.X)[:, 1]
    g = GraphSAGE(train.X.shape[1], hidden=32, seed=seed)
    g.fit(train.X, train.A, train.y, train.ext_mask, epochs=200)
    return g.predict_proba(test.X, test.A)


def stratified_bootstrap(y: np.ndarray, s: np.ndarray, fn, n_boot: int = 1000, seed: int = 0):
    rng = np.random.default_rng(seed)
    pos, neg = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
    vals = []
    for _ in range(n_boot):
        idx = np.concatenate([rng.choice(pos, pos.size), rng.choice(neg, neg.size)])
        vals.append(fn(y[idx], s[idx]))
    return float(fn(y, s)), float(np.quantile(vals, 0.025)), float(np.quantile(vals, 0.975))


def evaluate_setup(name, train_rows, test_rows) -> dict:
    out = {"setup": name}
    for cf in (False, True):
        tr = graph_from_windows(windows(train_rows), cf)
        te = graph_from_windows(windows(test_rows), cf)
        out.setdefault("train", counts(tr))
        out.setdefault("test", counts(te))
        m = te.ext_mask
        y = te.y[m]
        if tr.y[tr.ext_mask].sum() == 0 or y.sum() == 0:
            out["note"] = "need positives in both train and test; none here"
            return out
        for model in ("rf", "gnn"):
            key = f"{model}{'+counts' if cf else ''}"
            scores = np.mean([fit_predict(tr, te, s, model, cf)[m] for s in range(SEEDS)], axis=0)
            out[key] = {
                "pr_auc": stratified_bootstrap(y, scores, average_precision_score),
                "roc_auc": stratified_bootstrap(y, scores, roc_auc_score),
                "tpr_at_5pct_fpr": stratified_bootstrap(y, scores, lambda yy, ss: tpr_at_fpr(ss[yy == 1], ss[yy == 0], 0.05)),
            }
    out["base_rate"] = float(out["test"]["positives"] / max(out["test"]["scored_host_windows"], 1))
    return out


def main(data_dir: str) -> None:
    big = load_binetflow(os.path.join(data_dir, BIG))
    small = load_binetflow(os.path.join(data_dir, SMALL))
    wins = windows(big)
    # Split in time at the median window that contains botnet traffic, so both sides have positives.
    pos_idx = [i for i, w in enumerate(wins) if any(bad for _, _, bad in w)]
    cut = pos_idx[len(pos_idx) // 2] if len(pos_idx) >= 2 else len(wins) // 2
    first = [r for w in wins[:cut] for r in w]
    second = [r for w in wins[cut:] for r in w]
    print(f"big capture: {len(wins)} one-minute windows, botnet traffic in {len(pos_idx)}; time split at window {cut}")
    results = [evaluate_setup("within (big capture: first half -> second half)", first, second),
               evaluate_setup("cross (big capture -> small capture, different botnet)", big, small)]
    for r in results:
        print(f"\n== {r['setup']}")
        print(f"   train {r.get('train')}   test {r.get('test')}   base rate {r.get('base_rate', 0):.4f}")
        if "note" in r:
            print("  ", r["note"])
            continue
        print(f"   {'model':12}{'PR-AUC':>26}{'ROC-AUC':>26}{'TPR @ 5% FPR':>26}")
        for k in ("rf", "gnn", "rf+counts", "gnn+counts"):
            v = r[k]
            f = lambda t: f"{t[0]:.2f} [{t[1]:.2f}, {t[2]:.2f}]"
            print(f"   {k:12}{f(v['pr_auc']):>26}{f(v['roc_auc']):>26}{f(v['tpr_at_5pct_fpr']):>26}")
    os.makedirs("results", exist_ok=True)
    with open(os.path.join("results", "real_ctu13.json"), "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    print("\nSaved results\\real_ctu13.json")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else r"C:\Users\USER\Downloads\ctu13-data")
