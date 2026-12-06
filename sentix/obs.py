"""Observability: structured (JSON) logs and Prometheus-style metrics, standard library only.

Logs are one JSON object per line so they can be grepped or shipped. Metrics are counters and gauges that can be
rendered in the Prometheus text format and served on 127.0.0.1 only. Nothing here ever logs a secret: callers pass
identifiers (alert ids, IPs, result names), never keys or tokens' signatures.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        body = {"ts": round(record.created, 3), "level": record.levelname.lower(),
                "logger": record.name, "msg": record.getMessage()}
        body.update(getattr(record, "fields", {}))
        if record.exc_info:
            body["error"] = self.formatException(record.exc_info).splitlines()[-1]
        return json.dumps(body, sort_keys=True, default=str)


def get_logger(name: str = "sentix", path: str | None = None, level: int = logging.INFO) -> logging.Logger:
    log = logging.getLogger(name)
    log.setLevel(level)
    log.propagate = False
    if not getattr(log, "_sentix_configured", False):
        h = logging.StreamHandler()
        h.setFormatter(JsonFormatter())
        log.addHandler(h)
        log._sentix_configured = True  # type: ignore[attr-defined]
        log._sentix_paths = set()      # type: ignore[attr-defined]
    if path and os.path.abspath(path) not in log._sentix_paths:    # type: ignore[attr-defined]
        fh = logging.FileHandler(path, encoding="utf-8")
        fh.setFormatter(JsonFormatter())
        log.addHandler(fh)
        log._sentix_paths.add(os.path.abspath(path))               # type: ignore[attr-defined]
    return log


def event(log: logging.Logger, level: int, msg: str, **fields) -> None:
    log.log(level, msg, extra={"fields": fields})


class Metrics:
    """Thread-safe counters and gauges."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple], float] = {}
        self._gauges: dict[tuple[str, tuple], float] = {}

    @staticmethod
    def _key(name: str, labels: dict | None) -> tuple[str, tuple]:
        return name, tuple(sorted((labels or {}).items()))

    def inc(self, name: str, amount: float = 1.0, **labels) -> None:
        with self._lock:
            k = self._key(name, labels)
            self._counters[k] = self._counters.get(k, 0.0) + amount

    def set(self, name: str, value: float, **labels) -> None:
        with self._lock:
            self._gauges[self._key(name, labels)] = float(value)

    def get(self, name: str, **labels) -> float:
        k = self._key(name, labels)
        with self._lock:
            return self._counters.get(k, self._gauges.get(k, 0.0))

    def snapshot(self) -> dict:
        with self._lock:
            return {"counters": {self._fmt(k): v for k, v in self._counters.items()},
                    "gauges": {self._fmt(k): v for k, v in self._gauges.items()}}

    @staticmethod
    def _fmt(key: tuple[str, tuple]) -> str:
        name, labels = key
        if not labels:
            return name
        inner = ",".join(f'{Metrics._ident(k)}="{Metrics._clean(v)}"' for k, v in labels)
        return f"{Metrics._ident(name)}{{{inner}}}"

    @staticmethod
    def _clean(value) -> str:
        """Label values may come from attacker-influenced fields: allow only plain printable characters, so a value
        can never close the quote, add a series, or start a new line in the exposition format."""
        return "".join(c if (32 <= ord(c) < 127 and c not in '"\\{}') else "_" for c in str(value))[:80]

    @staticmethod
    def _ident(name) -> str:
        return "".join(c if (c.isalnum() or c == "_") else "_" for c in str(name))

    def render(self) -> str:
        """Prometheus text exposition format."""
        snap = self.snapshot()
        lines = []
        for kind, table in (("counter", snap["counters"]), ("gauge", snap["gauges"])):
            seen = set()
            for series in sorted(table):
                base = series.split("{", 1)[0]
                if base not in seen:
                    lines.append(f"# TYPE {base} {kind}")
                    seen.add(base)
                lines.append(f"{series} {table[series]:g}")
        return "\n".join(lines) + "\n"


def serve_metrics(metrics: Metrics, port: int) -> HTTPServer:
    """Serve /metrics on 127.0.0.1 only (never all interfaces). Returns the server; call .shutdown() to stop."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path != "/metrics":
                self.send_error(404)
                return
            body = metrics.render().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):  # keep the console quiet
            pass

    server = HTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Stopwatch:
    def __enter__(self):
        self.t0 = time.perf_counter()
        return self

    def __exit__(self, *exc):
        self.seconds = time.perf_counter() - self.t0
