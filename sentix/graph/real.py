"""Real data: CTU-13 botnet captures (Stratosphere Lab / CTU Prague, CC-BY).

The .binetflow files are bidirectional NetFlow with a label per flow. They are UNTRUSTED input:
every field is validated and a bad row is skipped, never trusted or executed.

Honest caveats about this data:
  * Flows labelled "Background" are UNLABELLED, not confirmed benign. They are treated as negatives, which
    adds label noise.
  * Each scenario has only a handful of infected hosts, so node-level results rest on very few positives.
  * Host-windows from the same capture are not independent; the confidence intervals understate that.
"""
from __future__ import annotations

import csv
import datetime as dt
import ipaddress

import numpy as np
from scipy import sparse

from .data import Flow, Graph, build_graph

INTERNAL = ("147.32.",)          # the CVUT network where the infected machines live
REJECTED_STATES = {"RST", "REQ"}  # reset, or a request that never got a reply
WINDOW_S = 60


def _int(text: str, default: int = 0) -> int:
    try:
        return int(text, 0)  # also accepts hex ports like 0x0303
    except (TypeError, ValueError):
        return default


def load_binetflow(path: str) -> list[tuple[float, Flow, bool]]:
    """Returns (epoch_seconds, flow, from_botnet) for every valid row."""
    out: list[tuple[float, Flow, bool]] = []
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
        if not header:
            return out
        col = {name: i for i, name in enumerate(header)}
        need = ("SrcAddr", "DstAddr", "Dport", "State", "StartTime", "TotPkts", "TotBytes", "Label")
        if any(n not in col for n in need):
            raise ValueError(f"unexpected columns in {path}")
        for row in reader:
            if len(row) < len(header):
                continue
            try:
                src = str(ipaddress.ip_address(row[col["SrcAddr"]].strip()))
                dst = str(ipaddress.ip_address(row[col["DstAddr"]].strip()))
                t = dt.datetime.strptime(row[col["StartTime"]][:19], "%Y/%m/%d %H:%M:%S").replace(
                    tzinfo=dt.timezone.utc).timestamp()
            except ValueError:
                continue
            flow: Flow = (src, dst, _int(row[col["Dport"]]), max(_int(row[col["TotBytes"]]), 0),
                          max(_int(row[col["TotPkts"]]), 0), row[col["State"]] in REJECTED_STATES)
            out.append((t, flow, "From-Botnet" in row[col["Label"]]))
    out.sort(key=lambda r: r[0])
    return out


def stack_graphs(graphs: list[Graph]) -> Graph:
    """Disjoint union: windows stay separate graphs but share one feature matrix and one model."""
    if not graphs:
        raise ValueError("no graphs")
    return Graph(
        nodes=[f"w{i}:{n}" for i, g in enumerate(graphs) for n in g.nodes],
        X=np.vstack([g.X for g in graphs]),
        A=sparse.block_diag([g.A for g in graphs], format="csr"),
        y=np.concatenate([g.y for g in graphs]),
        ext_mask=np.concatenate([g.ext_mask for g in graphs]),
        kinds={}, index={},
    )


def windows(rows, window_s: int = WINDOW_S) -> list[list[tuple[float, Flow, bool]]]:
    """Group time-ordered rows into consecutive fixed windows (empty windows dropped)."""
    if not rows:
        return []
    t0 = rows[0][0]
    groups: dict[int, list] = {}
    for r in rows:
        groups.setdefault(int((r[0] - t0) // window_s), []).append(r)
    return [groups[k] for k in sorted(groups)]


def window_graph(rows, count_features: bool = False) -> Graph:
    flows = [f for _, f, _ in rows]
    kinds = {f[0]: "botnet" for _, f, bad in rows if bad}     # the infected host is the SOURCE of From-Botnet flows
    return build_graph(flows, kinds, set(), use_tor=False, count_features=count_features,
                       internal_prefixes=INTERNAL, malicious_kinds={"botnet"}, eval_on="internal")


def graph_from_windows(wins, count_features: bool = False) -> Graph:
    return stack_graphs([window_graph(w, count_features) for w in wins])
