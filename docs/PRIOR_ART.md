# Prior art check

I ran a small web search for each claim. **This is not a systematic literature review.** Each topic got
one or two searches, results were read as search-result excerpts, not full papers, and the numbers in them
are unverified. Treat "not found" as "not found in a quick search", never as "does not exist".

## Verdict in one table

| Sentix idea | Existing work found | Honest status |
|---|---|---|
| Gate an LLM agent with capabilities, provenance and policies so untrusted data cannot steer actions | CaMeL, "Defeating Prompt Injections by Design" ([arXiv 2503.18813](https://arxiv.org/abs/2503.18813)), plus follow-ups (CaMeLoT, multi-agent CaMeL, enterprise CaMeL) | **Not novel.** Sentix applies the same family of ideas; its taint check is far simpler than CaMeL's interpreter |
| LLM-driven security remediation restricted to a closed set of intents with validated arguments, "block IP", log-injection guardrail | "Constrained-Action AI Remediation for SIEM/XDR via a NeMo-Guardrails Proxy" ([arXiv 2610.09906](https://arxiv.org/pdf/2610.09906)) | **Very close prior art.** This is essentially the Sentix gateway idea; it must be cited and compared |
| Capability tokens minted from the detector's trusted fields for firewall actions | Nothing found using that exact mechanism (one search) | Possibly a small difference in mechanism; unverified |
| Spoofed sources make automated blocking hit innocents | Known as a concern: patents on automated blacklisting and spoof-aware filtering, Purdue intrusion-response work ([Purdue](https://engineering.purdue.edu/dcsl/projects/intrusionresponse/summary.html), [UBC TR](https://www.cs.ubc.ca/sites/default/files/tr/2005/TR-2005-16_0.pdf)) | **Concept is not novel.** The quantified bound with a spoof-aware budget is Sentix's own small contribution |
| The block *budget itself* is an attack target (a flood exhausts it so the real attacker is not blocked) | No peer-reviewed analysis found in two searches; informal "SOC denial-of-service" posts on alert flooding ([example](https://securityarsenal.com/hub/forums/security/soc-denial-of-service-when-phishing-targets-the-analyst-not-the-user)) | **The most plausibly under-explored piece**, but two searches do not prove it |
| Structural (edge-injection) evasion of graph-based intrusion detectors | Formalised in [arXiv 2403.11830](https://arxiv.org/abs/2403.11830); shown devastating in [arXiv 2503.20281](https://arxiv.org/pdf/2503.20281) (two adversarial edges on LANL); defence work in [arXiv 2608.24454](https://arxiv.org/pdf/2608.24454) | **Not novel.** Sentix's evasion study reproduces a known weakness on simulated data |
| Conformal prediction with abstention for intrusion detection, including under attack | Botnet detection with a conformal layer ([arXiv 2409.00667](https://arxiv.org/abs/2409.00667)); a 2026 preprint that clean-calibrated conformal fails under perturbation; general work on conformal inference under attack ([arXiv 2405.08886](https://arxiv.org/pdf/2405.08886)) | **Not novel.** Sentix's "coverage breaks under adaptive padding" agrees with that line of work |
| Merkle-tree audit log for AI agents (RFC 6962 style) | IETF draft `draft-sharif-agent-audit-trail` (hash chains, optional Merkle anchoring per RFC 6962), `merkle-audit` on PyPI, other agent audit-trail projects ([IETF draft](https://datatracker.ietf.org/doc/html/draft-sharif-agent-audit-trail-06), [PyPI](https://pypi.org/project/merkle-audit/)) | **Not novel.** `translog.py` is a tested reimplementation of a known construction |
| Hybrid X25519 + ML-KEM key exchange, ML-DSA signatures | Standard (FIPS 203/204); hybrids are deployed | Engineering, not research |

## What this means for the project

- The honest framing is **an applied, tested integration and replication**, not a new method.
- The one thing the search did *not* find prior analysis of is **budget starvation of automated
  response** (section 3.2 of the write-up). If one idea is worth developing into a paper, it is that one, with a
  proper literature search, a real alert stream, and real attacker models.
- Anything beyond that table that the repository calls "novel" is unverified and should be read as "not
  checked".

## Suggested next searches

"capability-based LLM agent security", "least privilege tool calls agents", "alert flooding as denial of
service against automated response", "rate-limit exhaustion bypass", and the references of the papers above.
