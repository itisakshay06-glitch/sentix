"""Orchestrator: the trusted glue between detector, agent and Guard.

Trust rule that makes the design work: the capability token is minted from the
alert's TRUSTED fields (the detector's source_ip), never from anything the agent
or the log text said. So even a fully hijacked agent can only act on the one IP the
detector flagged.

Keep the minting key out of the agent's process.
"""
from __future__ import annotations

import secrets

from .agent import Alert, AnthropicAgent
from .capability import mint
from .guard import AuditLog, Signer, sign_command
from .healing import Healer


class Orchestrator:
    def __init__(self, agent: AnthropicAgent, healer: Healer, signer: Signer, audit: AuditLog,
                 cap_ttl_s: float = 300.0) -> None:
        self.agent, self.healer, self.signer, self.audit = agent, healer, signer, audit
        self.cap_ttl_s = cap_ttl_s

    def handle_alert(self, alert: Alert) -> str:
        # 1. Mint authority from trusted data only.
        try:
            cap = mint(self.signer, "block_ip", alert.source_ip, alert.alert_id, ttl_s=self.cap_ttl_s)
        except ValueError as e:
            self.audit.append({"result": "invalid_alert", "alert_id": alert.alert_id, "reason": str(e)})
            return "invalid_alert"

        # 2. Ask the agent. Any failure means no action (fail closed).
        try:
            proposal = self.agent.propose(alert)
        except Exception as e:  # network, auth, rate limit, SDK missing...
            self.audit.append({"result": "agent_error", "alert_id": alert.alert_id,
                               "error": type(e).__name__})
            return "agent_error"
        if proposal is None or proposal.action == "no_action":
            self.audit.append({"result": "no_action", "alert_id": alert.alert_id,
                               "rationale": proposal.rationale if proposal else "no usable proposal"})
            return "no_action"

        # 3. Sign the proposal as a command and hand it to Guard with the token.
        cmd = sign_command(self.signer, proposal.action, proposal.ip, secrets.token_hex(8))
        return self.healer.handle(cmd, cap)
