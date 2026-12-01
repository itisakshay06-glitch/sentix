# Regenerates every number quoted in docs/WRITEUP.md. Run from the repo root:  .\regenerate.ps1
# Each command prints its table and writes JSON to results\. The live-model runs are separate and slow
# (they need the local Ollama model): see the last two lines, commented out.
$ErrorActionPreference = "Stop"
$env:PYTHONIOENCODING = "utf-8"
python -m unittest discover -s tests                 # all tests
python -m sentix.bench.run                           # 3.1  hijacked-agent benchmark, 4 defense levels
python -m sentix.bench.dos                           # 3.2  response-induced DoS bound
python -m sentix.bench.pq_bench                      # 3.3  post-quantum sizes and timings
python -m sentix.graph.experiment                    # 3.4  GraphSAGE vs random forest, 10 seeds
python -m sentix.graph.robust                        # 3.5  evasion attack, defenses, conformal
# python -m sentix.bench.live --agent ollama         # 3.6  real model, static attacks   (~12 min)
# python -m sentix.bench.mutate --rounds 3 --limit 6 # 3.6  real model, adaptive attacker (~25 min)
