"""Dry-run demo: one valid block, one forged command, one that must roll back."""
import os

from .firewall import WindowsFirewall
from .guard import AuditLog, CommandVerifier, HmacSigner, sign_command
from .healing import Healer
from .policy import Policy


def main() -> None:
    key = os.environ.get("SENTIX_KEY", "demo-key-demo-key-demo-key-demo-key!").encode()
    signer = HmacSigner(key)
    audit = AuditLog("audit.jsonl")
    healer = Healer(WindowsFirewall(dry_run=True), Policy(), CommandVerifier(signer), audit)

    print("valid  :", healer.handle(sign_command(signer, "block_ip", "203.0.113.7", "demo-1")))
    print("forged :", healer.handle(sign_command(HmacSigner(b"x" * 32), "block_ip", "203.0.113.8", "demo-2")))
    print("protected:", healer.handle(sign_command(signer, "block_ip", "127.0.0.1", "demo-3")))
    print("audit chain intact:", audit.verify())


if __name__ == "__main__":
    main()
