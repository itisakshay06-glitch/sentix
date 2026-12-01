"""Self-healing loop: verify -> policy -> apply -> verify result -> rollback on failure -> audit."""
from __future__ import annotations

from typing import Callable

from .capability import Capability, CapabilityChecker, CapabilityDenied
from .firewall import Firewall
from .guard import AuditLog, Command, CommandVerifier, RejectedCommand
from .policy import Policy, PolicyViolation


class Healer:
    def __init__(self, fw: Firewall, policy: Policy, verifier: CommandVerifier, audit: AuditLog,
                 health_check: Callable[[], bool] = lambda: True,
                 capabilities: CapabilityChecker | None = None) -> None:
        self.fw, self.policy, self.verifier, self.audit = fw, policy, verifier, audit
        # health_check must return True when legitimate traffic still flows.
        self.health_check = health_check
        # When set, every command must carry a valid capability token (fail closed).
        self.capabilities = capabilities

    def handle(self, cmd: Command, cap: Capability | None = None) -> str:
        cap_id = cap.cap_id if cap else None
        try:
            self.verifier.verify(cmd)
            # Capability before policy: a forged or expired token must not be able to
            # spend the policy's rate-limit budget.
            if self.capabilities is not None:
                if cap is None:
                    raise CapabilityDenied("capability required")
                self.capabilities.authorize(cap, cmd.action, cmd.ip)
            addr = self.policy.check(cmd.action, cmd.ip)
        except (RejectedCommand, PolicyViolation, CapabilityDenied) as e:
            self.audit.append({"result": "rejected", "action": cmd.action, "ip": cmd.ip,
                               "cap_id": cap_id, "reason": str(e)})
            return "rejected"

        if cmd.action == "block_ip":
            self.fw.block(addr)
            if not (self.fw.is_blocked(addr) and self.health_check()):
                # Self-heal: the fix broke something or did not apply, so undo it.
                self.fw.unblock(addr)
                self.audit.append({"result": "rolled_back", "action": cmd.action, "ip": cmd.ip,
                                   "cap_id": cap_id})
                return "rolled_back"
        else:
            self.fw.unblock(addr)

        self.audit.append({"result": "applied", "action": cmd.action, "ip": cmd.ip, "cap_id": cap_id})
        return "applied"
