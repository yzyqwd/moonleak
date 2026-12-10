# MoonLeak

**High-performance secret scanner & reversible AI privacy redaction engine written in pure MoonBit.**

[English](README.md) | [简体中文](README.zh-CN.md) | [**Live Zero-Upload WASM Playground ↗**](https://yzyqwd.github.io/moonleak/)

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-MoonBit-purple.svg)](https://www.moonbitlang.com/)
[![Status](https://img.shields.io/badge/status-Active%20Development-brightgreen.svg)](#roadmap)

---

## Why MoonLeak?

Modern developers and AI agents face two converging security risks:
1. **Repository Secret Leaks**: API keys (OpenAI, Anthropic, Gemini, AWS, GitHub, Mooncakes), private keys, JWTs, and database URLs accidentally committed to Git.
2. **AI Prompt Privacy Exposure**: Sensitive credentials and PII (emails, phone numbers, IDs, tokens) pasted into LLMs inside logs, configs, and code snippets.

**MoonLeak** solves both with a single zero-dependency pure MoonBit core:
- **Aho-Corasick Multi-Pattern Pre-filtering**: $O(n)$ keyword screening skips 95%+ irrelevant text before regex evaluation.
- **Gitleaks TOML Rule Compatibility**: Native parser and RE2-compatible preprocessor supporting Gitleaks-style TOML rules, entropy thresholds, and allowlists.
- **Shannon Entropy & Context Scoring**: Filters out low-entropy placeholders and dummy secrets to minimize false positives.
- **Reversible AI Vault Redaction (`redact` / `restore`)**: Replaces secrets/PII with semantic placeholders (e.g., `{{MOONLEAK_OPENAI_KEY_1}}`) before sending to LLMs, then restores them losslessly.
- **SARIF 2.1.0 & Native CLI**: Single-binary scanner for CI/CD gates, Git Unified Diff scanning, and GitHub Code Scanning integration.
- **Zero-Upload Browser WASM Playground**: Runs 100% locally in the browser to sanitize logs and code before sending to AI tools.

---

## Architecture

```text
Input (Text / Files / Git Unified Diff)
   │
   ▼
[Gitleaks TOML Rules + Built-in Rules] ──▶ Rule Compiler (RE2 Preprocessor)
   │
   ▼
Multi-Stage Pipeline (Pure MoonBit Core: Native / Wasm-GC / JS)
   ├─ 1. Aho-Corasick Pre-filter (src/ac)
   ├─ 2. Linear-time Regex Matcher (ReDoS-safe)
   ├─ 3. Shannon Entropy Analyzer (src/entropy)
   ├─ 4. Allowlist & Context Filter (src/scanner)
   └─ 5. Nested Encoding Decoder (Base64 / URL)
   │
   ├──▶ Reporter (ANSI / JSON / SARIF 2.1.0) ──▶ Native CLI (cmd/cli)
   └──▶ Reversible Vault (redact ↔ restore)  ──▶ Zero-Upload WASM Playground (web/)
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
├── tests/fixtures/         # Unit, snapshot & Gitleaks parity fixtures
├── bench/                  # Throughput (MB/s) & WASM size (KB) benchmarks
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

# Scan a Git Unified Diff (added lines only)
git diff --cached > staged.diff
moon run cmd/cli -- diff staged.diff --fail-on-leak

# Redact logs before sending to an LLM, then restore the reply losslessly
moon run cmd/cli -- redact incident.log --pii --vault vault.json --output sanitized.log
moon run cmd/cli -- restore llm_reply.txt --vault vault.json

# List all active detection rules (40 credential rules + 4 optional PII rules)
moon run cmd/cli -- rules --pii
```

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

## Benchmarks & Parity (In Progress)

> Reproducible benchmark scripts and Gitleaks parity reports will be published in [`bench/`](bench/) during Milestones M6–M8.

| Metric | MoonLeak (Measured / Target) | Gitleaks (Baseline) |
| :--- | :--- | :--- |
| Scan Throughput (MB/s) | *CLI E2E: 161.6 MB/s clean · 24.4 MB/s 1 MB dirty (full vs-Gitleaks suite in M8)* | *M8 same-host run* |
| WASM Core Size (gzip-9) | **125.8 KB** (`333.7 KB` raw, `wasm-gc`, 44 rules + decoders + streaming restorer) | N/A |
| Official `gitleaks.toml` Compile | **222 / 222 (100%)** zero-edit compile | Reference |
| Gitleaks Parity Recall | *Target >= 95% (M6)* | Reference |

---

## Roadmap

- [x] **M1 (Week 1)**: Pure MoonBit Aho-Corasick automaton (`src/ac`) & Shannon entropy engine (`src/entropy`)
- [x] **M2 (Week 1)**: Gitleaks TOML rule compiler (`src/rules`) & core scanning pipeline (`src/scanner`) with 44 built-in rules
- [x] **M3 (Week 2)**: Reversible AI Vault (`src/vault`) & ANSI / JSON / SARIF 2.1.0 reporters (`src/reporter`)
- [x] **M4 (Week 2)**: Native CLI (`cmd/cli`), root `Engine` facade, Git Unified Diff scanning & dual-target CI
- [x] **M5 (Week 3)**: Base64/URL nested secret decoding, offline GitHub CRC32 / JWT structural validation, `RedactPolicy`, `StreamRestorer` & CLI `stdin` pipes
- [ ] **M6 (Week 4)**: Automated Gitleaks public test-suite parity verification (200+ samples)
- [x] **M7 (Week 5)**: Zero-upload browser WASM Playground (`cmd/wasm` + `web/playground`, 125.8 KB gzip) with live streaming restoration
- [ ] **M8 (Week 6)**: Same-host vs-Gitleaks throughput Benchmark, QuickCheck property tests (220+ tests) & `v1.0.0` release

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
