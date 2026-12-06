"""Plant one deliberate bug at a time in a COPY of the project and check that the exhaustive tests notice.

    python tools/mutation_check.py

A test suite that never fails proves nothing. This shows the suite in tests/test_exhaustive_capability.py can fail:
each "mutant" is a realistic mistake (an off-by-one boundary, a disabled check, a weakened limit). The working tree
is never modified. Takes about 3 minutes. Exit code 1 if any planted bug is missed.
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MUTANTS = [
    ("expiry boundary off by one (>= became >)", "sentix/capability.py", "if now >= cap.expires_at:", "if now > cap.expires_at:"),
    ("scope check disabled", "sentix/capability.py", "if addr not in net:", "if False:"),
    ("use limit off by one (in memory)", "sentix/capability.py", "if used >= cap.max_uses:", "if used > cap.max_uses:"),
    ("use limit off by one (durable store)", "sentix/state.py", "if used >= max_uses:", "if used > max_uses:"),
    ("IPv6 /64 overlap veto removed", "sentix/policy.py", "if pnet.version == tnet.version and pnet.overlaps(tnet):", "if False:"),
    ("prefix floor weakened /24 -> /16", "sentix/capability.py", "MIN_PREFIX = {4: 24, 6: 64}", "MIN_PREFIX = {4: 16, 6: 64}"),
    ("clock skew allowance ignored", "sentix/capability.py", "if cap.issued_at > now + MAX_CLOCK_SKEW_S:", "if cap.issued_at > now:"),
]


def main() -> int:
    caught = 0
    for name, rel, old, new in MUTANTS:
        work = tempfile.mkdtemp()
        dst = os.path.join(work, "sentix")
        shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(".git", "results", "__pycache__", ".venv", "state", "docs"))
        path = os.path.join(dst, rel)
        text = open(path, encoding="utf-8").read()
        if old not in text:
            print(f"SKIPPED (the code changed; update this tool): {name}")
            shutil.rmtree(work, ignore_errors=True)
            continue
        open(path, "w", encoding="utf-8").write(text.replace(old, new, 1))
        r = subprocess.run([sys.executable, "-m", "unittest", "tests.test_exhaustive_capability"], cwd=dst,
                           capture_output=True, text=True)
        ok = r.returncode != 0
        caught += ok
        print(("CAUGHT " if ok else "MISSED ") + name)
        shutil.rmtree(work, ignore_errors=True)
    print(f"\n{caught}/{len(MUTANTS)} planted bugs were caught")
    return 0 if caught == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
