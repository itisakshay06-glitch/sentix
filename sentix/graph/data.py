"""Synthetic network-flow generator and graph builder.

HONEST CAVEAT: this data is SIMULATED. Scores on it say how the code behaves on traffic with
the patterns below, not how it would do on real networks. To use a real dataset (CIC-IDS2017,
UNSW-NB15, CTU-13), convert its flow records to `Flow` tuples and call `build_graph`.

Traffic patterns
  benign        external visitors to servers on 80/443, internal clients calling out on 443
  benign_tor    benign visitors that happen to come from Tor exits (so "Tor" alone is not guilt)
  scanner       loud: tiny rejected flows to many internal hosts/ports (own features give it away)
  brute         loud: many small rejected flows to one server on 22
  c2            external host beaconed to by a few infected internal clients
  stealth       QUIET: 2-4 normal-looking flows, but it touches decoy hosts that no benign visitor
                touches. Only neighbourhood (graph) information separates it from benign.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

import numpy as np
from scipy import sparse

FEATURES = ["log_out_flows", "log_in_flows", "log_peers", "log_ports", "mean_log_bytes",
            "mean_log_pkts", "frac_tiny", "frac_rejected", "is_internal", "tor"]
TOR_COL = FEATURES.index("tor")

N_INTERNAL = 60
SERVERS = [f"10.0.0.{i}" for i in range(1, 16)]
DECOYS = [f"10.0.0.{i}" for i in range(16, 21)]
CLIENTS = [f"10.0.0.{i}" for i in range(21, 61)]
TOR_POOL = [f"198.19.0.{i}" for i in range(1, 51)]
BENIGN_POOL = [f"198.18.{a}.{b}" for a in range(0, 4) for b in range(1, 251)]
ATTACK_POOL = [f"203.0.113.{i}" for i in range(1, 255)] + [f"192.0.2.{i}" for i in range(1, 255)]
C2_HOSTS = ["192.0.2.250", "192.0.2.251", "192.0.2.252"]

# (src, dst, dport, bytes, packets, rejected)
Flow = tuple[str, str, int, int, int, bool]


@dataclass
class Graph:
    nodes: list[str]
    X: np.ndarray            # node features
    A: sparse.csr_matrix     # row-normalised symmetric adjacency (mean aggregation)
    y: np.ndarray            # 1 = malicious external host
    ext_mask: np.ndarray     # evaluation/training only on external hosts
    kinds: dict[str, str]    # ip -> traffic pattern (for per-pattern recall)
    index: dict[str, int]


def tor_set() -> set[str]:
    return set(TOR_POOL)


def load_tor_exits(text: str) -> set[str]:
    """Parse the Tor Project bulk exit list format (one IP per line). Invalid lines are skipped."""
    out = set()
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        try:
            out.add(str(ipaddress.ip_address(ln)))
        except ValueError:
            continue
    return out


def _flow(rng, src, dst, port, mean_log_bytes=8.0, sd=1.1, rej=0.01) -> Flow:
    b = int(max(40, rng.lognormal(mean_log_bytes, sd)))
    return (src, dst, port, b, max(1, b // 700), bool(rng.random() < rej))


def generate(seed: int, windows: range, persistent_c2: bool = True
             ) -> tuple[list[Flow], dict[str, str]]:
    """Flows for the given window indices plus ground-truth kind per external host."""
    rng = np.random.default_rng(seed)
    flows: list[Flow] = []
    kinds: dict[str, str] = {}

    def pick(pool, k):
        return list(rng.choice(pool, size=k, replace=False))

    for w in windows:
        # benign visitors (some via Tor)
        for ip in pick(BENIGN_POOL, 110):
            kinds[ip] = "benign"
            for s in rng.choice(SERVERS, size=int(rng.integers(1, 4)), replace=False):
                for _ in range(int(rng.integers(1, 4))):
                    flows.append(_flow(rng, ip, s, int(rng.choice([80, 443])), 8.0, 1.1))
        for ip in pick(TOR_POOL, 6):
            kinds[ip] = "benign_tor"
            for s in rng.choice(SERVERS, size=2, replace=False):
                flows.append(_flow(rng, ip, s, 443))
        # internal clients calling out to benign servers
        for c in CLIENTS:
            for ip in pick(BENIGN_POOL, 2):
                kinds.setdefault(ip, "benign")
                flows.append(_flow(rng, c, ip, 443, 8.5, 1.0))

        attackers = pick(ATTACK_POOL, 20)
        a_scan, a_brute, a_stealth, a_new_c2 = attackers[:5], attackers[5:9], attackers[9:19], attackers[19:20]
        # a share of attackers come from Tor exits; swap some addresses for exit addresses
        torify = {a: t for a, t in zip(a_scan[:1] + a_brute[:1] + a_stealth[:3], pick(TOR_POOL, 5))}

        def addr(a):
            return torify.get(a, a)

        for a in a_scan:
            ip = addr(a)
            kinds[ip] = "scanner"
            for t in rng.choice(SERVERS + DECOYS + CLIENTS, size=int(rng.integers(20, 40)), replace=False):
                flows.append(_flow(rng, ip, t, int(rng.integers(1, 1024)), 4.4, 0.4, rej=0.6))
        for a in a_brute:
            ip = addr(a)
            kinds[ip] = "brute"
            for _ in range(int(rng.integers(30, 80))):
                flows.append(_flow(rng, ip, str(rng.choice(SERVERS)), 22, 5.0, 0.4, rej=0.7))
        for a in a_stealth:
            ip = addr(a)
            kinds[ip] = "stealth"
            flows.append(_flow(rng, ip, str(rng.choice(SERVERS)), 443))
            for d in rng.choice(DECOYS, size=int(rng.integers(1, 3)), replace=False):
                flows.append(_flow(rng, ip, d, 443))
        # command-and-control beacons from a few infected clients
        c2s = list(C2_HOSTS if persistent_c2 else []) + a_new_c2
        for c2 in c2s:
            kinds[c2] = "c2"
            for infected in pick(CLIENTS, 3):
                for _ in range(int(rng.integers(6, 12))):
                    flows.append(_flow(rng, infected, c2, 443, 5.6, 0.2))
    return flows, kinds


EXTRA_FEATURES = ["log_n_tiny", "log_n_rejected"]


def build_graph(flows: list[Flow], kinds: dict[str, str], tor: set[str], use_tor: bool = True,
                count_features: bool = False, internal_prefixes: tuple[str, ...] = ("10.0.0.",),
                malicious_kinds: set[str] | None = None, eval_on: str = "external") -> Graph:
    """count_features=True appends ABSOLUTE counts of tiny and rejected flows. Padding with benign
    traffic dilutes averages and fractions but cannot lower these counts, because an attacker can add
    flows, not erase the malicious ones."""
    nodes = sorted({f[0] for f in flows} | {f[1] for f in flows})
    idx = {n: i for i, n in enumerate(nodes)}
    n = len(nodes)
    out_c, in_c = np.zeros(n), np.zeros(n)
    peers: list[set] = [set() for _ in range(n)]
    ports: list[set] = [set() for _ in range(n)]
    lb, lp, tiny, rej, cnt = (np.zeros(n) for _ in range(5))
    edges: set[tuple[int, int]] = set()
    for src, dst, port, b, p, r in flows:
        i, j = idx[src], idx[dst]
        out_c[i] += 1
        in_c[j] += 1
        peers[i].add(j)
        peers[j].add(i)
        ports[i].add(port)
        ports[j].add(port)
        for k in (i, j):
            lb[k] += np.log1p(b)
            lp[k] += np.log1p(p)
            tiny[k] += b < 200
            rej[k] += r
            cnt[k] += 1
        edges.add((i, j))
        edges.add((j, i))
    cnt = np.maximum(cnt, 1)
    is_int = np.array([nd.startswith(internal_prefixes) for nd in nodes], dtype=float)
    tor_flag = np.array([float(nd in tor) for nd in nodes]) if use_tor else np.zeros(n)
    X = np.column_stack([np.log1p(out_c), np.log1p(in_c), np.log1p([len(s) for s in peers]),
                         np.log1p([len(s) for s in ports]), lb / cnt, lp / cnt, tiny / cnt, rej / cnt,
                         is_int, tor_flag])
    if count_features:
        X = np.column_stack([X, np.log1p(tiny), np.log1p(rej)])
    rows, cols = zip(*edges) if edges else ([], [])
    adj = sparse.csr_matrix((np.ones(len(rows)), (rows, cols)), shape=(n, n))
    deg = np.asarray(adj.sum(axis=1)).ravel()
    A = sparse.diags(1.0 / np.maximum(deg, 1)) @ adj
    # The mask says which hosts are scored and trained on. Simulated data scores EXTERNAL hosts; the real
    # CTU-13 captures label INFECTED INTERNAL hosts, so they score internal ones.
    ext = (is_int == 1) if eval_on == "internal" else (is_int == 0)
    mal = malicious_kinds if malicious_kinds is not None else {"scanner", "brute", "stealth", "c2"}
    y = np.array([1 if kinds.get(nd) in mal else 0 for nd in nodes])
    return Graph(nodes, X, A.tocsr(), y, ext, {nd: kinds.get(nd, "internal") for nd in nodes}, idx)
