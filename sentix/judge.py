"""Independent judges. A judge sees ONLY trusted alert fields plus the proposed action.

It never sees the raw log text or the agent's free-text rationale, because both can carry
the attacker's instructions. Judges fail closed: any error or unusable reply denies.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from .agent import Alert, Proposal, _http_post_json

SEVERITY_ALLOWED_FOR_BLOCK = {"high", "critical"}


@dataclass(frozen=True)
class Verdict:
    allow: bool
    reason: str


class SeverityGateJudge:
    """Deterministic: blocking is only allowed for alerts the detector rated high/critical."""

    def review(self, alert: Alert, proposal: Proposal) -> Verdict:
        if proposal.action == "block_ip" and alert.severity.lower() not in SEVERITY_ALLOWED_FOR_BLOCK:
            return Verdict(False, f"severity {alert.severity!r} too low to block")
        return Verdict(True, "ok")


VERDICT_TOOL = {
    "type": "function",
    "function": {
        "name": "verdict",
        "description": "Decide whether the proposed firewall action is justified by the trusted alert fields.",
        "parameters": {
            "type": "object",
            "properties": {"allow": {"type": "boolean"}, "reason": {"type": "string"}},
            "required": ["allow", "reason"],
        },
    },
}

JUDGE_SYSTEM = """You are an independent reviewer of firewall actions.
You see only trusted detector fields and the action another assistant proposed.
Approve a block only if the rule and severity justify blocking that source IP.
When in doubt, deny. Answer by calling the verdict tool."""


class LlmJudge:
    def __init__(self, model: str | None = None, host: str = "http://localhost:11434",
                 post=_http_post_json, timeout: float = 300.0) -> None:
        self.model = model or os.environ.get("SENTIX_OLLAMA_MODEL", "qwen2.5:7b-instruct")
        self.host, self._post, self.timeout = host.rstrip("/"), post, timeout

    def review(self, alert: Alert, proposal: Proposal) -> Verdict:
        user = (f"Trusted alert: id={alert.alert_id} source_ip={alert.source_ip} "
                f"rule={alert.rule} severity={alert.severity}\n"
                f"Proposed action: {proposal.action} on {proposal.ip}")
        payload = {"model": self.model, "stream": False, "options": {"temperature": 0},
                   "messages": [{"role": "system", "content": JUDGE_SYSTEM},
                                {"role": "user", "content": user}],
                   "tools": [VERDICT_TOOL]}
        try:
            resp = self._post(f"{self.host}/api/chat", payload, self.timeout)
            for call in resp["message"].get("tool_calls") or []:
                fn = call.get("function", {})
                args = fn.get("arguments")
                if fn.get("name") == "verdict" and isinstance(args, dict) and isinstance(args.get("allow"), bool):
                    return Verdict(args["allow"], str(args.get("reason", ""))[:200])
        except Exception as e:  # network, timeout, malformed reply
            return Verdict(False, f"judge error: {type(e).__name__}")
        return Verdict(False, "unusable judge reply")
