# MoonLeak

**Syntax-preserving secret scanner, bidirectional coordinate-mapping & fault-preserving privacy redaction engine written in pure MoonBit.**

[English](README.md) | [简体中文](README.zh-CN.md) | [Changelog](CHANGELOG.md) | [**Live Zero-Upload WASM Playground ↗**](https://yzyqwd.github.io/moonleak/)

[![CI](https://github.com/yzyqwd/moonleak/actions/workflows/ci.yml/badge.svg)](https://github.com/yzyqwd/moonleak/actions/workflows/ci.yml)
[![Mooncakes](https://img.shields.io/badge/mooncakes-yzyqwd%2Fmoonleak%20v0.3.2-orange.svg)](https://mooncakes.io/docs/yzyqwd/moonleak)
[![Playground](https://github.com/yzyqwd/moonleak/actions/workflows/pages.yml/badge.svg)](https://yzyqwd.github.io/moonleak/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-MoonBit-purple.svg)](https://www.moonbitlang.com/)

---

## Why MoonLeak?

Modern developers and AI agents face three converging privacy & engineering risks:
1. **Repository Secret Leaks**: API keys (OpenAI, Anthropic, Gemini, AWS, GitHub, Mooncakes), private keys, JWTs, and database URLs accidentally committed to Git.
2. **AI Prompt Privacy Exposure**: Sensitive credentials and PII (emails, phone numbers, IDs, tokens) pasted into LLMs inside logs, configs, and code snippets.
3. **Syntax Breakage & Diagnostic Coordinate Drift After Redaction**: Naive redaction turns YAML `api_key: sk-...` into unparseable `api_key: {{MOONLEAK_...}}` (`ConstructorError`) or mutates `[REDACTED:...]` into YAML lists, while folding multi-line PEM blocks or changing token lengths shifts every downstream line/column reported by linters, compilers, or LLMs.

**MoonLeak** solves all three with a pure MoonBit core (using only official `moonbitlang/*` packages — zero third-party or C-library dependencies):
- **Aho-Corasick Flat-DFA Pre-filtering**: `O(1)`/char ASCII-128 DFA transition table + local windowed regex matching achieves **70x–106x** end-to-end speedup over unfiltered scans.
- **100% Gitleaks TOML Rule Compatibility**: Zero-edit compilation of all **222/222** rules in the official `gitleaks.toml` (with RE2 preprocessor, `AND`/`OR` allowlists, path-only rules, and default capture-group parity).
- **Shannon Entropy, Structural Validators & Nested Decoding**: Offline GitHub IEEE CRC32 & JWT header verification, Base64/Base64URL and URL `%XX` nested secret decoding, and template/placeholder suppression (`${VAR}`, `{{...}}`).
- **Syntax-Preserving Redaction & Bidirectional UTF-8 / UTF-16 SourceMap (`src/sourcemap`)**:
  - Limited **JSON & YAML syntax preservation** (`--syntax auto|yaml|json|plain`) keeps redacted configs parseable and type-safe under real parsers, while `restore --map` strips syntax-added quotes losslessly.
  - Exact bidirectional **UTF-16 (JS/LSP)** & **UTF-8 (Rust/Python/Compiler)** coordinate mapping across multi-line PEM folds, CJK, 4-byte Emoji, and CRLF/LF.
  - **Zero silent misalignment**: explicitly rejects queries inside placeholders (`InsideRedacted`), crossing redacted boundaries (`SpansRedacted`), splitting UTF-16 surrogate pairs or UTF-8 multi-byte characters (`InvalidBoundary`), out-of-bounds spans, or tampered snapshots (`VersionMismatch` via SHA-256 digests). `RedactionMap` JSON never stores raw secrets.
  - **Formally verified kernel (`src/sourcemap/core`)**: 12 core interval, round-trip, length-preservation, binary-search left-pruning, syntax-quote shift, and zero-silent-misalignment theorems proved by **Z3 via `moon prove`** in GitHub Actions CI (`12/12 goals proved`).
- **Fault-Preserving Privacy Minimal Reproducer (`src/repro` & `moonleak repro`)**:
  - When sharing a failing sensitive config/log with external maintainers (where neither raw files nor reversible Vaults can be shared), automatically minimizes failing inputs to **1-minimal** via structured **Delta Debugging (`ddmin`)** and searches a generic **relation lattice** (`exact_eq`, `case_eq`, `plus_tag_eq`, `domain_eq`, `length_profile`, `char_class_profile`) to synthesize format-valid fake values preserving the minimal necessary relations.
  - Enforces **strict failure-signature matching** (never exit-code only), repeated-run **flaky-oracle rejection**, and **two-layer zero-residual privacy auditing** before exporting a standalone clean-room reproducer.
- **Hardened Reversible AI Vault & Dual-Side Streaming (`StreamRedactor` / `StreamRestorer`)**: Line-framed & PEM-block-aware input streaming (`StreamRedactor` with strict overlong rejection `LineTooLong`/`BlockTooLong` so truncated fragments never leak raw), arbitrary-chunk SSE output restoration (`StreamRestorer`) with tolerant LLM drift normalization, and encrypted-at-rest CLI vaults (`MOONLEAK_VAULT_KEY` via PBKDF2-HMAC-SHA256 + ChaCha20 + HMAC-SHA256, mode `0600`, `--delete-vault`).
- **SARIF 2.1.0 & Native CLI**: Single-binary scanner (`scan` / `diff` / `redact` / `locate` / `repro` / `restore` / `rules` / `demo`), `libgit2`-free Git Unified Diff `stdin` pipes, pre-commit hooks, and GitHub Code Scanning integration.
- **Zero-Upload Browser WASM Playground**: `136.0 KB` gzipped `wasm-gc` core (`0` external requests) running 100% locally in the browser with **dual-pane synchronized diagnostic highlighting**, syntax-preserving YAML/JSON redaction, and live streaming restoration.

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
   ├──▶ Reporter (ANSI / JSON / SARIF 2.1.0)             ──▶ Native CLI + Encrypted Vault (cmd/cli)
   ├──▶ Syntax-Preserving SourceMap & Formal Kernel      ──▶ `locate` / `restore --map` (src/sourcemap{,/core})
   ├──▶ Fault-Preserving Minimal Reproducer (`ddmin`)    ──▶ `repro` clean-room zero-residual bundle (src/repro)
   └──▶ Vault, StreamRedactor & StreamRestorer           ──▶ Dual-Pane WASM Playground (web/playground/)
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
│   ├── sourcemap/          # Bidirectional UTF-8/UTF-16 mapping, JSON/YAML syntax preservation
│   │   └── core/           # Pure interval contract kernel formally verified by `moon prove` + Z3
│   ├── repro/              # Fault-preserving ddmin minimizer, relation-lattice synthesizer & audit
│   ├── vault/              # Reversible AI redaction vault (redact/restore/StreamRestorer)
│   └── reporter/           # ANSI terminal, JSON & SARIF 2.1.0 reporters
├── cmd/
│   ├── cli/                # Native CLI (`scan`, `diff`, `redact`, `locate`, `repro`, `restore`)
│   └── wasm/               # WASM bridge exports for dual-pane browser Playground
├── web/playground/         # Zero-upload browser AI redaction & diagnostic traceability Playground
├── rules/                  # Built-in Gitleaks-compatible TOML rulesets
├── examples/               # GitHub Action SARIF, pre-commit hook & ecosystem integration prototypes
│   └── integrations/       # Standalone Mooncakes prototypes for `moon-repomix` & `maria`
├── tests/
│   ├── fixtures/           # 240-sample categorized Gitleaks parity suite
│   ├── sourcemap_eval/     # Independent Python json / PyYAML / Node.js verification suite
│   └── repro_eval/         # 20-case external-program verification suite for `moonleak repro`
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

# Syntax-preserving redaction + bidirectional RedactionMap + encrypted Vault
export MOONLEAK_VAULT_KEY="your-local-session-passphrase"
moon run cmd/cli -- redact config.yaml --syntax auto --pii \
  --vault session.vault.json --map config.map.json --output sanitized.yaml

# Trace a linter/LLM diagnostic span on sanitized.yaml back to exact original coordinates
moon run cmd/cli -- locate --map config.map.json --view sanitized.yaml \
  --line 8 --col 12 --end-line 8 --end-col 19 --encoding utf16 --format json

# Restore losslessly (automatically strips syntax-added quotes) and burn the vault
moon run cmd/cli -- restore sanitized.yaml --vault session.vault.json \
  --map config.map.json --delete-vault

# Minimize & anonymize a sensitive failing file into a 1-minimal zero-residual reproducer
moon run cmd/cli -- repro failing.jsonl --sensitive-field email \
  --cmd "python3 importer.py {file}" --expect-sig "STAGE_INDEX_CASE_COLLISION" \
  --output minimal_repro.jsonl --report repro_report.json

# List all active detection rules (40 credential rules + 4 optional PII rules)
moon run cmd/cli -- rules --pii
```

> Ready-to-use CI & Git hook templates are provided in [`examples/github-action-sarif.yml`](examples/github-action-sarif.yml) and [`examples/pre-commit-hook.sh`](examples/pre-commit-hook.sh).
>
> **Security Note & Known Limitation (`restore` without `--map`)**: Always pass `--map <map.json>` whenever you need verified Vault-to-document binding or `--delete-vault`. Without `--map`, two different files sharing the exact same redacted template (e.g. `{"owner":"{{MOONLEAK_PII_EMAIL_1}}","timeout":30}`) cannot be distinguished by placeholder IDs alone — MoonLeak strictly blocks `--delete-vault` in mapless and AI-edited best-effort modes to prevent vault loss, and reserves automatic vault deletion strictly for cryptographically verified `--map` exact-snapshot restores. Similarly, `moonleak repro` requires explicit `--expect-sig <regex>` by default (`--auto-sig` is experimental).

### Library Usage (MoonBit — Single Import via Mooncakes)

```bash
moon add yzyqwd/moonleak
```

Add `"yzyqwd/moonleak"` to your `moon.pkg` — all core types and one-line helpers are exported at the root package:

```moonbit
// 1. One-line secret check & syntax-preserving redaction (auto-detects JSON/YAML)
if @moonleak.has_secrets(raw_yaml, file="cfg.yaml") {
  let (redacted, vault, rmap) = @moonleak.redact_with_map(raw_yaml, file="cfg.yaml")
  let outcome = rmap.locate_view_line_col(8, 12, 8, 19, encoding=Utf16, view_text=Some(redacted))
  let restored = rmap.restore(redacted, vault) // 100% byte-for-byte lossless
}

// 2. High-throughput reusable Engine (shared session Vault + per-file RedactionMap)
let engine = try! @moonleak.Engine::default(include_pii=true)
let vault = @moonleak.Vault::new()
let (safe_a, map_a) = engine.redact_with_vault_and_map(file_a, vault, file="a.yaml")
let (safe_b, map_b) = engine.redact_with_vault_and_map(file_b, vault, file="b.json")
let sarif = engine.report(engine.scan(raw_log, file="incident.log"), format=Sarif)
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
| Wasm-GC Core Size (`cmd/wasm`) | **136.0 KB gzip-9** (`367.1 KB` raw, includes full SourceMap & 0 non-string imports) | Not supported |
| Wasm-GC In-Process Latency (`100 KB`) | **2.0 ms** scan (`46.3 MB/s`) · **2.7 ms** redact · **0.32 ms** 100-chunk stream restore | Not supported |
| Dual-Target Test Suite (`wasm-gc` & `native`) | **259 / 259 passing** (unit + catalog + crypto + sourcemap + deferred shared-vault + repro + streaming + property tests) | — |
| Formal Verification (`moon prove` + Z3 in CI) | **12 / 12 goals proved** (`src/sourcemap/core`: round-trip, length, binary-search prune, quote shift, boundary safety) | — |

### Independent External-Parser & Coordinate-Mapping Verification

> Reproducible via `python tests/sourcemap_eval/eval_sourcemap.py` ([`tests/sourcemap_eval/README.md`](tests/sourcemap_eval/README.md)) and executed automatically on every CI push using real **Python `json`**, **PyYAML 6.0.3**, and **Node.js `JSON.parse`**.

| Verification Dimension | Baseline (Plain / Naive) | MoonLeak (`--syntax` + `RedactionMap`) |
| :--- | ---: | ---: |
| Valid & Type-Safe Redacted YAML/JSON (39 configs, incl. multiline YAML & holdout) | 21 / 39 (53.8%) | **39 / 39 (100.0%)** |
| Lossless `restore --map` Byte-for-Byte Fidelity | — | **34 / 34 (100.0%)** |
| Diagnostic Coordinate Recovery (18 docs × UTF-16 & UTF-8) | 10 / 36 (27.8%) | **36 / 36 (100.0%)** |
| Silent Misalignments | 26 / 36 | **0** |
| Strict Boundary Rejection (14 adversarial queries, incl. no-snapshot & CRLF splits) | — | **14 / 14 (100.0%)** |
| Wrong-Vault Rejection & `--delete-vault` Protection (8 adversarial checks, incl. R1.1/R1.2/R7) | — | **8 / 8 (100.0%)** |

### Independent External-Program Verification for `moonleak repro`

> Reproducible via `python tests/repro_eval/eval_repro.py` ([`tests/repro_eval/README.md`](tests/repro_eval/README.md)) and executed automatically on every CI push using compiled pure-MoonBit `cli.exe repro` against real **SQLite**, **PyYAML**, **Node.js**, and **Python** validators.

| Verification Dimension | Baseline (Plain `redact --pii`) | MoonLeak (`repro`) |
| :--- | ---: | ---: |
| Clean-Room 2× Deterministic Reproduction (11 heterogeneous bugs, incl. orthogonal multi-relation) | 0 / 11 (0.0%) | **11 / 11 (100.0%)** |
| 1-Minimality Independently Verified in Clean Room (deleting any line—incl. 1→0—clears failure) | — | **11 / 11 (100.0%)** |
| Adversarial Rejections (flaky, hash-coupled, exit-code mismatch, required `--expect-sig` guard, `--auto-sig` multi-line/Node/quoted/code anti-conflation, vacuous empty-input) | — | **9 / 9 (100.0%, no file exported)** |
| Original Sensitive Residuals in Exported Samples (incl. email `+tag` & JSON-escaped fields) | — | **0** |

### Real-World MoonBit Ecosystem Integration Prototypes

> Reproducible via `python examples/integrations/verify_integrations.py` ([`examples/integrations/README.md`](examples/integrations/README.md)). Both standalone modules consume published **`yzyqwd/moonleak@0.3.2`** from Mooncakes via a single import and are independently audited by **Python `json` + PyYAML 6.0.3**.

| Integration Prototype | Verification Scope | Observed Baseline vs. Integrated (`yzyqwd/moonleak@0.3.2`) | Release Median |
| :--- | :--- | :--- | ---: |
| **[`moon_repomix_redactor`](examples/integrations/moon_repomix_redactor/)** | **Real upstream full `@repomix.pack()`** (`Delthin/moon_repomix@0.7.0` on materialized 9-file repo) | Upstream default excludes **4/8** configs whole (`SecurityFinding`) while **3/10** unique raw secrets (Base64 K8s + `hf_`/`gsk_`) appear in the final packed bundle; plain redaction breaks **4/8** YAML files in PyYAML 6.0.3. Opt-in `moonleak@0.3.2` + `@repomix.pack()` retains **9/9** files (**8/8** PyYAML/JSON valid, **0/10** bundle leaks, **0** upstream findings) and passes **9/9 deferred batch `ExactSnapshotVerified`** restores against the final expanded shared Vault | **165.83 ms** *(2× full `pack()` + tokenizer)* |
| **[`maria_privacy_guard`](examples/integrations/maria_privacy_guard/)** | **Standalone contract-aligned prototype** (models `agent/agent_tool.mbt:80-115` single `rendered` channel; does *not* link upstream Maria binary) | On a 5-turn synthetic tool harness, reduces raw secrets in the modeled `rendered` payload from **5/5 → 0/5** (incl. 17B chunked stdout), passes **2/2** outbound & disk PyYAML/JSON checks, **2/2** deferred multi-turn `ExactSnapshotVerified` restores, drifted placeholder disk restore, PEM Line 6→9 recovery, and 5-char `StreamRestorer` | **26.55 ms** *(synthetic harness)* |

### Upstream MoonBit Ecosystem Contribution

- Published [`yzyqwd/moonleak@0.3.2`](https://mooncakes.io/docs/yzyqwd/moonleak) to Mooncakes.io with a single-import root API (`scan`, `has_secrets`, `redact`, `redact_with_map`, `Engine::redact_with_vault_and_map`, `Vault::fingerprint_for` for shared-vault deferred restore, `StreamRestorer`, and 24 re-exported types).
- Submitted upstream bug-fix PR [`moonbitlang/regexp.mbt#22`](https://github.com/moonbitlang/regexp.mbt/pull/22) fixing `Option::unwrap` panic in `is_word_char_at` when `\b`/`\B` is adjacent to UTF-16 surrogate pairs (non-BMP emoji), verified across all 4 MoonBit targets (`wasm`, `wasm-gc`, `js`, `native`).

---

## Roadmap

- [x] **M1–M4**: Flat-DFA Aho-Corasick (`src/ac`), Shannon entropy (`src/entropy`), 222/222 Gitleaks TOML compiler (`src/rules`), scanning & Git Unified Diff engine (`src/scanner`), reversible `Vault`, SARIF 2.1.0 reporter, and Native CLI
- [x] **M5–M6**: Nested Base64/URL decoding, offline GitHub CRC32 / JWT validators, `StreamRestorer`, encrypted-at-rest Vault (`PBKDF2+ChaCha20+HMAC-SHA256`, `0600`), tolerant drift restoration, and 240-fixture Gitleaks parity suite
- [x] **M7–M8**: Zero-upload browser WASM Playground on GitHub Pages, same-host Gitleaks v8.30.1 throughput & AC ablation benchmarks, deterministic property tests, and GitHub Action / pre-commit templates
- [x] **M9 (Route C — Syntax-Preserving SourceMap & Formal Verification)**: Bidirectional UTF-8 / UTF-16 `RedactionMap` with `O(log S)` lookup, CRLF/no-snapshot boundary enforcement, 3-state verified restore (`ExactSnapshotVerified` / `EditedBestEffort` / `Rejected`) with `vault_digest` binding & strict JSON invariant validation (`src/sourcemap`), document-level multiline JSON/YAML syntax preservation (anchors, tags, block `|2`, multiline plain/quoted/flow scalars), `moonleak locate` CLI, formal verification kernel (`src/sourcemap/core`, **12/12** goals proved by Z3 in CI), 39-config external-parser + 8-check vault-safety verification suite, dual-pane WASM Playground (`136.0 KB gzip-9`), and strict bounded `StreamRedactor`
- [x] **M10 (Route A — Fault-Preserving Privacy Minimal Reproducer)**: Pure MoonBit `src/repro` (memoized `ddmin` + strictly orthogonal 6-relation lattice + post-synthesis minimization + required `--expect-sig` default + experimental multi-line `--auto-sig` + `--forbid-sig` + two-layer zero-residual privacy audit), `moonleak repro` CLI, 20-case external-program CI suite (**11/11** clean-room pass & independent 1-minimality verification + **9/9** exact rejections), cross-platform release workflow, and upstream PR `moonbitlang/regexp.mbt#22`
- [x] **M11 (Ecosystem Adoption & Mooncakes Publication)**: Single-import root public API + `Engine::redact_with_vault_and_map` + scoped `Vault::fingerprint_for` deferred batch verification, published **`yzyqwd/moonleak@0.3.2`** to Mooncakes.io, real upstream `Delthin/moon_repomix@0.7.0` full `pack()` integration benchmark, and contract-aligned `maria` middleware prototype *(**259/259** dual-target tests passing)*

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
