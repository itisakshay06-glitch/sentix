"""Steps 4.1-4.5: baselines vs GraphSAGE, Tor-feature effect, explanations, integration.

    python -m sentix.graph.experiment

Train on windows 0-5, test on windows 6-9 generated with a different seed: the test graph is a
separate graph, so evaluation is inductive and time-ordered (no leakage through shared edges).
Data is SIMULATED (see data.py).
"""
from __future__ import annotations

import json
import os

import numpy as np
from scipy import sparse
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score

from ..agent import Alert
from .data import FEATURES, TOR_COL, Graph, build_graph, generate, tor_set
from .model import GraphSAGE


def make_graphs(seed: int, use_tor: bool = True) -> tuple[Graph, Graph]:
    tor = tor_set()
    tr_flows, tr_kinds = generate(seed, range(0, 6))
    te_flows, te_kinds = generate(seed + 1000, range(6, 10))
    return build_graph(tr_flows, tr_kinds, tor, use_tor), build_graph(te_flows, te_kinds, tor, use_tor)


def metrics(y, score, thr: float = 0.5) -> dict:
    pred = score >= thr
    return {"precision": round(float(precision_score(y, pred, zero_division=0)), 3),
            "recall": round(float(recall_score(y, pred, zero_division=0)), 3),
            "f1": round(float(f1_score(y, pred, zero_division=0)), 3),
            "pr_auc": round(float(average_precision_score(y, score)), 3),
            "roc_auc": round(float(roc_auc_score(y, score)), 3)}


def recall_by_kind(g: Graph, score: np.ndarray, thr: float = 0.5) -> dict:
    out = {}
    for kind in ("scanner", "brute", "c2", "stealth"):
        sel = np.array([g.kinds[n] == kind for n in g.nodes]) & g.ext_mask
        out[kind] = round(float((score[sel] >= thr).mean()), 3) if sel.any() else None
    return out


def run_models(seed: int, use_tor: bool) -> dict:
    tr, te = make_graphs(seed, use_tor)
    rf = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=seed, n_jobs=1)
    rf.fit(tr.X[tr.ext_mask], tr.y[tr.ext_mask])
    rf_score = np.zeros(len(te.nodes))
    rf_score[:] = rf.predict_proba(te.X)[:, 1]
    gnn = GraphSAGE(tr.X.shape[1], hidden=32, seed=seed)
    gnn.fit(tr.X, tr.A, tr.y, tr.ext_mask, epochs=300)
    g_score = gnn.predict_proba(te.X, te.A)
    m = te.ext_mask
    return {"rf": {**metrics(te.y[m], rf_score[m]), "recall_by_kind": recall_by_kind(te, rf_score)},
            "gnn": {**metrics(te.y[m], g_score[m]), "recall_by_kind": recall_by_kind(te, g_score)},
            "n_test_hosts": int(m.sum()), "n_test_malicious": int(te.y[m].sum())}


def explain_node(model: GraphSAGE, g: Graph, ip: str, k: int = 3) -> dict:
    """Occlusion explanation: how much does the score move if one neighbour (or one feature) is removed?"""
    i = g.index[ip]
    base = float(model.predict_proba(g.X, g.A)[i])
    row = g.A.getrow(i)
    nbrs = row.indices
    impacts = []
    for j in nbrs:
        A2 = g.A.tolil(copy=True)
        A2[i, j] = 0.0
        s = A2[i].sum()
        if s > 0:
            A2[i] = A2[i] / s
        impacts.append((g.nodes[j], round(base - float(model.predict_proba(g.X, A2.tocsr())[i]), 4)))
    impacts.sort(key=lambda t: -abs(t[1]))
    feat = []
    for f, name in enumerate(FEATURES):
        X2 = g.X.copy()
        X2[i, f] = model.mu[f]  # replace with the training mean
        feat.append((name, round(base - float(model.predict_proba(X2, g.A)[i]), 4)))
    feat.sort(key=lambda t: -abs(t[1]))
    return {"ip": ip, "score": round(base, 3), "top_neighbours": impacts[:k], "top_features": feat[:k]}


def to_alerts(g: Graph, score: np.ndarray, threshold: float = 0.8, limit: int = 50) -> list[Alert]:
    """Turn high scores into Sentix alerts. Rule/severity/source_ip are trusted (our model);
    raw_log is only descriptive text for the agent and is fenced as untrusted there."""
    out = []
    order = np.argsort(-score)
    for i in order:
        if len(out) >= limit or score[i] < threshold:
            break
        if not g.ext_mask[i]:
            continue
        sev = "critical" if score[i] >= 0.97 else "high"
        out.append(Alert(f"gnn-{g.nodes[i]}", g.nodes[i], "gnn_suspicious_host", sev,
                         f"graph model score {score[i]:.2f}"))
    return out


SEEDS = 10


def main() -> None:
    from ..bench.stats import bootstrap_ci, fmt
    results = {}
    for use_tor in (True, False):
        runs = [run_models(seed, use_tor) for seed in range(SEEDS)]
        agg = {}
        for model in ("rf", "gnn"):
            keys = ("precision", "recall", "f1", "pr_auc", "roc_auc")
            agg[model] = {k: bootstrap_ci([r[model][k] for r in runs]) for k in keys}
            agg[model]["recall_by_kind"] = {
                kd: bootstrap_ci([r[model]["recall_by_kind"][kd] for r in runs
                                  if r[model]["recall_by_kind"][kd] is not None])
                for kd in ("scanner", "brute", "c2", "stealth")}
        results["with_tor_feature" if use_tor else "without_tor_feature"] = agg
    print(f"\nSIMULATED data; {SEEDS} seeds; mean [95% bootstrap CI]; train windows 0-5, test 6-9 (separate graph)\n")
    for name, agg in results.items():
        print(f"== {name} ==")
        print(f"{'':5}{'precision':>20}{'recall':>20}{'pr_auc':>20}{'stealth recall':>20}")
        for model in ("rf", "gnn"):
            a = agg[model]
            print(f"{model:5}{fmt(a['precision'], digits=2):>20}{fmt(a['recall'], digits=2):>20}"
                  f"{fmt(a['pr_auc'], digits=2):>20}{fmt(a['recall_by_kind']['stealth'], digits=2):>20}")
        print()
    os.makedirs("results", exist_ok=True)
    with open(os.path.join("results", "graph.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, default=list)
    print("Saved results\\graph.json")


if __name__ == "__main__":
    main()
