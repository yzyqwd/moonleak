# MoonLeak

**High-performance secret scanner & reversible AI privacy redaction engine written in pure MoonBit.**

[English](README.md) | [简体中文](README.zh-CN.md) | [**Live Zero-Upload WASM Playground ↗**](https://yzyqwd.github.io/moonleak/)

[![CI](https://github.com/yzyqwd/moonleak/actions/workflows/ci.yml/badge.svg)](https://github.com/yzyqwd/moonleak/actions/workflows/ci.yml)
[![Playground](https://github.com/yzyqwd/moonleak/actions/workflows/pages.yml/badge.svg)](https://yzyqwd.github.io/moonleak/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-MoonBit-purple.svg)](https://www.moonbitlang.com/)

---

## Why MoonLeak?

Modern developers and AI agents face two converging security risks:
1. **Repository Secret Leaks**: API keys (OpenAI, Anthropic, Gemini, AWS, GitHub, Mooncakes), private keys, JWTs, and database URLs accidentally committed to Git.
2. **AI Prompt Privacy Exposure**: Sensitive credentials and PII (emails, phone numbers, IDs, tokens) pasted into LLMs inside logs, configs, and code snippets.

**MoonLeak** solves both with a pure MoonBit core (using only official `moonbitlang/*` packages — zero third-party or C-library dependencies):
- **Aho-Corasick Flat-DFA Pre-filtering**: `O(1)`/char ASCII-128 DFA transition table + local windowed regex matching achieves **70x–106x** end-to-end speedup over unfiltered scans.
- **100% Gitleaks TOML Rule Compatibility**: Zero-edit compilation of all **222/222** rules in the official `gitleaks.toml` (with RE2 preprocessor, `AND`/`OR` allowlists, path-only rules, and default capture-group parity).
- **Shannon Entropy, Structural Validators & Nested Decoding**: Offline GitHub IEEE CRC32 & JWT header verification, Base64/Base64URL and URL `%XX` nested secret decoding, and template/placeholder suppression (`${VAR}`, `{{...}}`).
- **Hardened Reversible AI Vault (`redact` / `restore` / `StreamRestorer`)**: Replaces secrets/PII with semantic placeholders (`{{MOONLEAK_OPENAI_API_KEY_1}}`), restores them losslessly across arbitrary LLM SSE token chunks, tolerates benign LLM formatting drift (`{{ moonleak_... }}`) while staying strictly Fail-Open on unknown IDs, and supports encrypted-at-rest CLI vaults (`MOONLEAK_VAULT_KEY` via PBKDF2-HMAC-SHA256 + ChaCha20 + HMAC-SHA256, `0600` mode, `--delete-vault`).
- **SARIF 2.1.0 & Native CLI**: Single-binary scanner for CI/CD gates, `libgit2`-free Git Unified Diff `stdin` pipes, pre-commit hooks, and GitHub Code Scanning integration.
- **Zero-Upload Browser WASM Playground**: `126.2 KB` gzipped `wasm-gc` core (`0` external requests) running 100% locally in the browser with live streaming restoration.

---

## Architecture

```text
Input (Text / Files / Git Unified Diff)
   │
   ▼
[Gitleaks TOML Rules + 44 Built-in Rules] ──▶ Rule Compiler (TOML + RE2 Preprocessor)
   │
   ▼
Multi-Stage Pipeline (Pure MoonBit Core: Native / Wasm-GC / JS)
   ├─ 1. Flat ASCII-128 DFA Aho-Corasick Pre-filter (src/ac, O(1)/char)
   ├─ 2. Local-Window Linear-time Regex & PEM Block Span Extension (src/scanner)
   ├─ 3. Shannon Entropy & Template/Placeholder Filter (src/entropy)
   ├─ 4. Global & Rule Allowlists (OR/AND) + Offline Validators (GitHub CRC32 / JWT)
   └─ 5. Nested Encoding Decoder (Base64 / Base64URL / URL %XX)
   │
   ├──▶ Reporter (ANSI / JSON / SARIF 2.1.0)    ──▶ Native CLI + Encrypted Vault (cmd/cli)
   └──▶ Reversible Vault & StreamRestorer       ──▶ Zero-Upload WASM Playground (web/playground/)
```

---

## Project Structure

```text
moonleak/
├── moon.mod                # MoonBit module manifest
├── moon.pkg                # Root package configuration
├── src/
│   ├── ac/                 # Pure MoonBit Aho-Corasick automaton
│   ├── entropy/            # Shannon entropy & placeholder filter
│   ├── rules/              # Gitleaks TOML parser & RE2 compatibility layer
│   ├── scanner/            # Multi-stage scan engine & Git diff parser
│   ├── vault/              # Reversible AI redaction vault (redact/restore)
│   └── reporter/           # ANSI terminal, JSON & SARIF 2.1.0 reporters
├── cmd/
│   ├── cli/                # Native CLI entrypoint
│   └── wasm/               # WASM bridge exports for browser Playground
├── web/playground/         # Zero-upload browser AI redaction Playground
├── rules/                  # Built-in Gitleaks-compatible TOML rulesets
├── examples/               # Ready-to-use GitHub Action SARIF & Git pre-commit hook
├── tests/fixtures/         # 240-sample categorized Gitleaks parity suite
├── bench/                  # Reproducible throughput (MB/s), ablation & WASM benchmarks
└── docs/                   # Proposal, architecture & design docs
```

---

## Quick Start

### Run the Native CLI

```bash
# Run the built-in scan + reversible AI redaction demo
moon run cmd/cli -- demo

# Scan a file or directory and emit SARIF 2.1.0 for GitHub Code Scanning
moon run cmd/cli -- scan . --format sarif --output results.sarif

# Scan a Git Unified Diff directly from stdin (added lines only)
git diff --cached | moon run cmd/cli -- diff - --fail-on-leak

# Redact logs with an encrypted-at-rest Vault (PBKDF2 + ChaCha20 + HMAC-SHA256, mode 0600),
# then restore LLM replies losslessly and burn the vault after use
export MOONLEAK_VAULT_KEY="your-local-session-passphrase"
moon run cmd/cli -- redact incident.log --pii --vault session.vault.json --output sanitized.log
moon run cmd/cli -- restore llm_reply.txt --vault session.vault.json --delete-vault

# List all active detection rules (40 credential rules + 4 optional PII rules)
moon run cmd/cli -- rules --pii
```

> Ready-to-use CI & Git hook templates are provided in [`examples/github-action-sarif.yml`](examples/github-action-sarif.yml) and [`examples/pre-commit-hook.sh`](examples/pre-commit-hook.sh).

### Library Usage (MoonBit)

```moonbit
let engine = @moonleak.Engine::default(include_pii=true)

// 1. Scan text and export OASIS SARIF 2.1.0
let findings = engine.scan(raw_log, file="incident.log")
let sarif = engine.report(findings, format=Sarif)

// 2. Reversible AI redaction (safe to paste into an LLM)
let (redacted, vault) = engine.redact(raw_log, file="incident.log")
// ... send `redacted` to LLM and receive `llm_reply` ...
let restored = vault.restore(llm_reply)
```

---

## Benchmarks & Parity

> Fully reproducible scripts live in [`bench/run_bench.py`](bench/run_bench.py) and [`tests/fixtures/parity_suite.py`](tests/fixtures/parity_suite.py). Measured on Windows 11 (`x86_64`), MoonBit `v1.0.0-rc2` (`--release`), and Gitleaks `v8.30.1` (`dir --no-banner`), reporting 5-run medians (end-to-end CLI wall time including startup & rule compilation).

### End-to-End Throughput vs. Gitleaks v8.30.1

| Corpus | Size | MoonLeak (default, 40 rules) | MoonLeak (`--no-decode`) | MoonLeak (`gitleaks.toml`, 222 rules) | Gitleaks v8.30.1 (222 rules) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `clean_10mb` (0 secrets) | 10.09 MB | **85.5 ms (118.0 MB/s)** | **58.3 ms (173.1 MB/s)** | **108.7 ms (92.9 MB/s)** | 406.9 ms (24.8 MB/s) |
| `mixed_5mb` (20 secrets) | 5.05 MB | **71.6 ms (70.4 MB/s)** | **56.5 ms (89.3 MB/s)** | **166.9 ms (30.2 MB/s)** | 372.8 ms (13.5 MB/s) |
| `dirty_1mb` (50 secrets) | 1.01 MB | **57.1 ms (17.7 MB/s)** | **53.9 ms (18.7 MB/s)** | **258.9 ms (3.9 MB/s)** | 372.5 ms (2.7 MB/s) |
| `repo_200files` (200 files) | 0.91 MB | **126.8 ms (7.2 MB/s)** | **95.3 ms (9.5 MB/s)** | **277.5 ms (3.3 MB/s)** | 320.7 ms (2.8 MB/s) |

### Accuracy Parity, Ablation & Wasm-GC Core

| Metric | MoonLeak (Measured) | Gitleaks v8.30.1 (Same Host) |
| :--- | :--- | :--- |
| Official `gitleaks.toml` Compile | **222 / 222 (100%)** zero-edit compile | Reference |
| 240-Fixture Parity (built-in 40 rules) | **100.00% Recall** (`120/120`) · **0.00% FPR** (`0/120`) · **F1 100.00%** | — |
| 240-Fixture Parity (shared 222 `gitleaks.toml`) | **76.67% Recall** (`92/120`, 100% category parity) · **0.83% FPR** (`1/120`) | 76.67% Recall (`92/120`) · 3.33% FPR (`4/120`) |
| AC Prefilter Ablation (`256 KB` clean / dirty) | **106.7x** (`24.4 ms` vs `2,607 ms`) / **70.7x** (`38.2 ms` vs `2,703 ms`) | — |
| Wasm-GC Core Size (`cmd/wasm`) | **126.2 KB gzip-9** (`334.4 KB` raw, 0 non-string imports) | Not supported |
| Wasm-GC In-Process Latency (`100 KB`) | **2.0 ms** scan (`46.3 MB/s`) · **2.7 ms** redact · **0.32 ms** 100-chunk stream restore | Not supported |
| Dual-Target Test Suite (`wasm-gc` & `native`) | **230 / 230 passing** (unit + catalog + crypto + deterministic property tests) | — |

---

## Roadmap

- [x] **M1 (Week 1)**: Pure MoonBit flat-DFA Aho-Corasick automaton (`src/ac`) & Shannon entropy engine (`src/entropy`)
- [x] **M2 (Week 1)**: Gitleaks TOML rule compiler (`src/rules`, 222/222 official rules) & core scanning pipeline (`src/scanner`) with 44 built-in rules
- [x] **M3 (Week 2)**: Reversible AI Vault (`src/vault`) & ANSI / JSON / SARIF 2.1.0 reporters (`src/reporter`)
- [x] **M4 (Week 2)**: Native CLI (`cmd/cli`), root `Engine` facade, Git Unified Diff scanning & dual-target CI
- [x] **M5 (Week 3)**: Base64/URL nested secret decoding, offline GitHub CRC32 / JWT structural validation, `RedactPolicy`, `StreamRestorer`, CLI `stdin` pipes, encrypted-at-rest Vault & tolerant drift restoration
- [x] **M6 (Week 4)**: Automated 240-sample categorized parity suite (`tests/fixtures/parity_suite.py`) verifying 100% built-in accuracy & 100% category parity with Gitleaks v8.30.1
- [x] **M7 (Week 5)**: Zero-upload browser WASM Playground (`cmd/wasm` + `web/playground`, 126.2 KB gzip) deployed on GitHub Pages with live streaming restoration
- [x] **M8 (Week 6)**: Same-host vs-Gitleaks throughput & AC ablation benchmark (`bench/`), deterministic property tests (**230 tests**), GitHub Action & pre-commit templates *(ready for `v1.0.0` release & `mooncakes.io` publication)*

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
