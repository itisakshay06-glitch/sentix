"""Self-healing loop: verify -> policy -> apply -> verify result -> rollback on failure -> audit."""
from __future__ import annotations

import time
from typing import Callable

from .capability import Capability, CapabilityChecker, CapabilityDenied
from .expiry import BlockLedger
from .firewall import Firewall
from .guard import AuditLog, Command, CommandVerifier, RejectedCommand
from .policy import Policy, PolicyViolation, canonical_target


class Healer:
    def __init__(self, fw: Firewall, policy: Policy, verifier: CommandVerifier, audit: AuditLog,
                 health_check: Callable[[], bool] = lambda: True,
                 capabilities: CapabilityChecker | None = None,
                 ledger: BlockLedger | None = None) -> None:
        self.fw, self.policy, self.verifier, self.audit = fw, policy, verifier, audit
        self.ledger = ledger  # when set, every block gets a deadline and `sweep` removes it
        # health_check must return True when legitimate traffic still flows.
        self.health_check = health_check
        # When set, every command must carry a valid capability token (fail closed).
        self.capabilities = capabilities

    def handle(self, cmd: Command, cap: Capability | None = None, ctx=None) -> str:
        cap_id = cap.cap_id if cap else None
        try:
            self.verifier.verify(cmd)
            # Capability before policy: a forged or expired token must not be able to
            # spend the policy's rate-limit budget.
            if self.capabilities is not None:
                if cap is None:
                    raise CapabilityDenied("capability required")
                self.capabilities.authorize(cap, cmd.action, cmd.ip)
            addr = canonical_target(self.policy.check(cmd.action, cmd.ip, ctx=ctx))
        except (RejectedCommand, PolicyViolation, CapabilityDenied) as e:
            self.audit.append({"result": "rejected", "action": cmd.action, "ip": cmd.ip,
                               "cap_id": cap_id, "reason": str(e)})
            return "rejected"

        error = None
        try:
            if cmd.action == "block_ip":
                self.fw.block(addr)
                ok = self.fw.is_blocked(addr) and self.health_check()
            else:
                self.fw.unblock(addr)
                ok = True
        except Exception as e:  # backend failure mid-change: treat as a failed change
            ok, error = False, type(e).__name__

        if not ok:
            # Self-heal: the fix broke something, did not apply, or crashed halfway. Undo it.
            try:
                if cmd.action == "block_ip":
                    self.fw.unblock(addr)
                rolled = "rolled_back"
            except Exception as e:
                rolled = "rollback_failed"  # needs drift repair / a human; never pretend success
                error = f"{error or ''}/{type(e).__name__}"
                if self.ledger is not None and cmd.action == "block_ip":
                    # The rule may still be live: give it a deadline so it cannot become permanent.
                    self.ledger.add(str(addr), time.time() + self.policy.block_ttl_s(ctx))
            self.audit.append({"result": rolled, "action": cmd.action, "ip": cmd.ip,
                               "cap_id": cap_id, "error": error})
            return rolled

        if self.ledger is not None:
            if cmd.action == "block_ip":
                self.ledger.add(str(addr), time.time() + self.policy.block_ttl_s(ctx))
            else:
                self.ledger.remove(str(addr))
        self.audit.append({"result": "applied", "action": cmd.action, "ip": cmd.ip, "cap_id": cap_id})
        return "applied"
