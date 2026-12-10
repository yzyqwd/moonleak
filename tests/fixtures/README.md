# MoonLeak 240-Sample Parity Suite

Automated categorized detection accuracy suite containing **240 independent fixtures** (**120 positive secrets** + **120 hard negative samples**) across 10 categories:

1. AI & LLM (`14 pos / 12 neg`)
2. Cloud Providers (`14 pos / 12 neg`)
3. VCS & Package Registries (`16 pos / 14 neg`)
4. Payment & Commerce (`10 pos / 10 neg`)
5. Messaging & SaaS (`12 pos / 12 neg`)
6. Private Keys (`8 pos / 10 neg`)
7. Auth & JWT (`12 pos / 12 neg`)
8. Database & Generic (`14 pos / 14 neg`)
9. Encoded & Nested Base64 / URL (`12 pos / 12 neg`)
10. Real-World Code Noise (`8 pos / 12 neg`)

All credentials are synthesized deterministically at runtime inside a temporary directory so no raw secret literals are ever stored in Git.

## Quick Run

```bash
# Built-in 40 credential rules (fails if Recall < 95% or FPR > 3%)
python tests/fixtures/parity_suite.py

# MoonLeak running official Gitleaks 222-rule TOML
python tests/fixtures/parity_suite.py --rules /path/to/gitleaks.toml --min-recall 75 --max-fpr 10

# Reference comparison using official Gitleaks native binary
python tests/fixtures/parity_suite.py --gitleaks-bin /path/to/gitleaks --min-recall 75 --max-fpr 10
```

## Reference Results (Same 240 Fixtures)

| Engine & Ruleset | TP / 120 | FN | FP / 120 | Recall | FPR | Precision | F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **MoonLeak (built-in 40 rules)** | **120** | **0** | **0** | **100.00%** | **0.00%** | **100.00%** | **100.00%** |
| **MoonLeak (`gitleaks.toml`, 222 rules)** | **92** | 28 | **1** | **76.67%** | **0.83%** | **98.92%** | **86.38%** |
| Gitleaks v8.30.1 Native (222 rules) | 92 | 28 | 4 | 76.67% | 3.33% | 95.83% | 85.19% |

> Under the exact same official 222-rule `gitleaks.toml`, MoonLeak achieves **100% category-by-category true-positive parity (92/92)** with Gitleaks v8.30.1 while cutting hard-negative false positives by **4x** (`0.83%` vs `3.33%`).
