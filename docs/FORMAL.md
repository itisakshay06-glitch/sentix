# Formal verification of the capability rules: what was done, and what was not

## What was asked for
A machine-checked argument that Guard's capability tokens obey their rules: no token authorizes an address outside its
scope, none is accepted outside its validity window or for another action, none can be used more than its limit, and
the policy never lets a block cover a protected address.

## What was NOT possible: a Z3 proof
The plan was to prove these with the Z3 theorem prover (over all 2^32 IPv4 and 2^128 IPv6 addresses). The package
(`z3-solver` 5.5.0.0, 17.7 MB, MIT) installed, but **Windows Application Control blocked its native library
(`libz3.dll`)** on this machine, the same policy that earlier blocked `cryptography` under the Jenkins service
account. Bypassing a security control is not something to do to make a test pass, so the package was uninstalled and
**no Z3 proof exists**. If that policy is relaxed (or on another machine), a Z3 model of `CapabilityChecker.authorize`
plus `Policy.check` is the natural next step and would turn "checked on a bounded universe" into "proved for all
addresses" (for the model, with a differential test tying the model to the code).

## What was done instead: exhaustive verification of the real code over a closed universe
`tests/test_exhaustive_capability.py` runs the **actual implementation** (not a model) over a complete bounded space:

| Property | Universe covered completely |
|---|---|
| Scope: a token authorizes exactly the addresses in its network | every address in 203.0.113.0/24 against every network inside it, prefixes /24 to /32 (511 networks, 130,816 decisions), plus 9 outside addresses (including IPv6 and IPv4-mapped IPv6) against each |
| Narrowness: a token never authorizes more addresses than its prefix holds (<= 256) | all 511 networks |
| Mint floor: broader than /24 (IPv4) or /64 (IPv6) is refused | every prefix length /0 to /32 and /0 to /128 |
| Use limit: exactly `max_uses` succeed, never more | every limit 1..10, in memory and with the durable SQLite store across a restart before every attempt |
| Validity window, both boundaries, clock-skew allowance | a dense grid of issue time, lifetime and clock, including values just before, at, and after each boundary |
| Action binding: only the exact action string is accepted | 7 look-alike strings (case, whitespace, newline, empty) |
| Policy protected ranges (IPv4) | every one of the 511 networks as the protected range, against every address |
| Policy IPv6 /64 widening never swallows a protected address | protected networks of lengths /60 to /128 against hosts at the edges of 16 adjacent /64s; expected values computed with independent integer arithmetic |

All of it passes (11 tests, about 25 seconds).

### Do these tests have teeth? Mutation check
`python tools/mutation_check.py` copies the project and plants one realistic bug at a time. **All 7 planted bugs were
caught**: expiry off by one, scope check disabled, use limit off by one (memory and durable store), the IPv6 /64
veto removed, the prefix floor weakened from /24 to /16, and the clock-skew allowance ignored.

## What this does and does not establish
* It **does**: show the real code is correct on every case in a large closed universe, including all boundaries, and
  that the suite detects the bugs it targets.
* It does **not**: prove anything for addresses outside the universe. The IPv4 universe is one /24 and the IPv6 check
  samples host bits; the logic is bitwise and uniform, so a bug that appears only in a different /24 is unlikely, but
  unlikely is not proven.
* It does **not** cover concurrency (a different suite does: 12 threads racing for one nonce, 15 for a token) or
  the cryptographic signature checks (covered by the unit tests and the forged/tampered-token tests).
* **Residual risk:** the proof gap above, and anything that depends on the orchestrator being uncompromised.
