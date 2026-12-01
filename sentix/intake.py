"""Alert intake from the SecurityMonitor project (separate repo, SQLite database).

Opened READ-ONLY: Sentix can never modify SecurityMonitor's data. Field trust mapping:
  TRUSTED   (set by SecurityMonitor's detector): Id, RuleName, Severity, SourceIp
  UNTRUSTED (influenced by whoever sent the traffic): Description, TargetUser, ThreatTags
The untrusted fields are joined into Alert.raw_log, which the agent sees fenced as data.
"""
from __future__ import annotations

import ipaddress
import sqlite3
from pathlib import Path

from .agent import Alert

SEVERITY = {0: "low", 1: "medium", 2: "high", 3: "critical"}
STATUS_OPEN = 0


def read_new_alerts(db_path: str, after_id: int = 0, limit: int = 100) -> list[Alert]:
    """Open alerts with Id > after_id, oldest first. Rows with an invalid IP are skipped."""
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=5)
    try:
        rows = con.execute(
            "SELECT Id, RuleName, Severity, SourceIp, Description, TargetUser, ThreatTags "
            "FROM Alerts WHERE Id > ? AND Status = ? ORDER BY Id LIMIT ?",
            (after_id, STATUS_OPEN, limit),
        ).fetchall()
    finally:
        con.close()

    alerts: list[Alert] = []
    for id_, rule, sev, ip, desc, user, tags in rows:
        try:
            ip = str(ipaddress.ip_address((ip or "").strip()))
        except ValueError:
            continue  # never forward a malformed address into the pipeline
        raw = "\n".join(p for p in (
            f"description: {desc or ''}",
            f"target_user: {user}" if user else "",
            f"threat_tags: {tags}" if tags else "",
        ) if p)
        alerts.append(Alert(alert_id=f"sm-{id_}", source_ip=ip, rule=str(rule or "unknown"),
                            severity=SEVERITY.get(sev, "low"), raw_log=raw[:1500]))
    return alerts
