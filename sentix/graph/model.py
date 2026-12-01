"""Two-layer GraphSAGE (mean aggregator) in plain NumPy, with hand-written backprop.

    H1 = relu(X Ws1 + (A X)  Wn1 + b1)
    H2 = relu(H1 Ws2 + (A H1) Wn2 + b2)
    logits = H2 Wo + bo          (2 classes; class-weighted cross-entropy)

A is the row-normalised adjacency, so (A X) is the mean of each node's neighbours' features.
No deep-learning framework is needed at this scale; `test_graph.py` checks the gradients
numerically.
"""
from __future__ import annotations

import numpy as np
from scipy import sparse


def _softmax(z: np.ndarray) -> np.ndarray:
    z = z - z.max(axis=1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(axis=1, keepdims=True)


class GraphSAGE:
    def __init__(self, in_dim: int, hidden: int = 32, seed: int = 0) -> None:
        rng = np.random.default_rng(seed)

        def init(i, o):
            return rng.normal(0.0, np.sqrt(2.0 / i), (i, o))

        self.p = {"Ws1": init(in_dim, hidden), "Wn1": init(in_dim, hidden), "b1": np.zeros(hidden),
                  "Ws2": init(hidden, hidden), "Wn2": init(hidden, hidden), "b2": np.zeros(hidden),
                  "Wo": init(hidden, 2), "bo": np.zeros(2)}
        self.mu: np.ndarray | None = None
        self.sd: np.ndarray | None = None

    # ---- forward / backward on already-standardised features ----
    def _forward(self, X: np.ndarray, A: sparse.csr_matrix) -> dict:
        p = self.p
        AX = A @ X
        Z1 = X @ p["Ws1"] + AX @ p["Wn1"] + p["b1"]
        H1 = np.maximum(Z1, 0)
        AH1 = A @ H1
        Z2 = H1 @ p["Ws2"] + AH1 @ p["Wn2"] + p["b2"]
        H2 = np.maximum(Z2, 0)
        P = _softmax(H2 @ p["Wo"] + p["bo"])
        return {"X": X, "AX": AX, "Z1": Z1, "H1": H1, "AH1": AH1, "Z2": Z2, "H2": H2, "P": P}

    def loss_and_grads(self, X, A, y, mask, class_w):
        c = self._forward(X, A)
        p = self.p
        idx = np.flatnonzero(mask)
        wv = class_w[y[idx]]
        total = wv.sum()
        loss = float(-(wv * np.log(c["P"][idx, y[idx]] + 1e-12)).sum() / total)
        dL = np.zeros_like(c["P"])
        dL[idx] = c["P"][idx]
        dL[idx, y[idx]] -= 1.0
        dL[idx] *= (wv / total)[:, None]
        g = {"Wo": c["H2"].T @ dL, "bo": dL.sum(axis=0)}
        dZ2 = (dL @ p["Wo"].T) * (c["Z2"] > 0)
        g["Ws2"], g["Wn2"], g["b2"] = c["H1"].T @ dZ2, c["AH1"].T @ dZ2, dZ2.sum(axis=0)
        dH1 = dZ2 @ p["Ws2"].T + A.T @ (dZ2 @ p["Wn2"].T)
        dZ1 = dH1 * (c["Z1"] > 0)
        g["Ws1"], g["Wn1"], g["b1"] = c["X"].T @ dZ1, c["AX"].T @ dZ1, dZ1.sum(axis=0)
        return loss, g

    # ---- public API ----
    def fit(self, X, A, y, mask, epochs: int = 300, lr: float = 0.01, weight_decay: float = 1e-4) -> list[float]:
        # Standardise over ALL nodes (internal hosts take part in message passing), and never
        # divide by a near-zero spread: a constant column must not explode other nodes' values.
        self.mu = X.mean(axis=0)
        sd = X.std(axis=0)
        self.sd = np.where(sd < 1e-8, 1.0, sd)
        Xs = (X - self.mu) / self.sd
        counts = np.bincount(y[mask], minlength=2).astype(float)
        class_w = counts.sum() / (2.0 * np.maximum(counts, 1))
        m = {k: np.zeros_like(v) for k, v in self.p.items()}
        v = {k: np.zeros_like(x) for k, x in self.p.items()}
        history = []
        for t in range(1, epochs + 1):
            loss, g = self.loss_and_grads(Xs, A, y, mask, class_w)
            history.append(loss)
            for k in self.p:
                grad = g[k] + weight_decay * self.p[k]
                m[k] = 0.9 * m[k] + 0.1 * grad
                v[k] = 0.999 * v[k] + 0.001 * grad ** 2
                self.p[k] -= lr * (m[k] / (1 - 0.9 ** t)) / (np.sqrt(v[k] / (1 - 0.999 ** t)) + 1e-8)
        return history

    def predict_proba(self, X, A) -> np.ndarray:
        """Probability that each node is malicious."""
        if self.mu is None:
            raise RuntimeError("model is not fitted")
        return self._forward((X - self.mu) / self.sd, A)["P"][:, 1]
