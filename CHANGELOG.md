# Changelog

All notable changes to **MoonLeak** are documented in this file.

## [Unreleased]

### Added
- **Bidirectional UTF-8 / UTF-16 Coordinate Mapping (`src/sourcemap`)**:
  - `RedactionMap`, `LineTable`, `TextSpan`, `MapSegment`, and `MapOutcome` with exact offset and 1-based `(line, column)` mapping in both UTF-16 code units (JS/LSP/MoonBit `String`) and UTF-8 bytes (Rust/Python/compilers).
  - Multiline folding (e.g., PEM private key blocks) and CRLF/LF preservation.
  - Strict boundary validation and explicit rejection (`InsideRedacted`, `SpansRedacted`, `InvalidBoundary` on UTF-16 surrogate splits & UTF-8 multi-byte splits, `OutOfBounds`, and `VersionMismatch` via SHA-256 snapshot digests) guaranteeing **0 silent misalignments**.
  - `RedactionMap` JSON serialization never persists raw original secrets.
- **Limited JSON & YAML Syntax-Preserving Redaction (`src/sourcemap/syntax.mbt`)**:
  - `--syntax <plain|json|yaml|auto>` on `moonleak redact` and `Engine::redact_with_map`.
  - Prevents unquoted YAML placeholders (`{{...}}`) from raising `ConstructorError` and masks (`[REDACTED:...]`) from mutating strings into YAML lists; preserves YAML block scalars (`|`, `|-`, `>`) and extends JSON escaped `\n` PEM spans cleanly.
  - Lossless `moonleak restore --map <map.json> --vault <vault.json>` strips syntax-added outer quotes to restore exact byte-for-byte original documents.
- **Diagnostic Traceability CLI (`moonleak locate`)**:
  - Bidirectional mapping via `--line/--col` or `--offset/--end-offset`, `--encoding utf16|utf8`, `--view`/`--orig` snapshot digest check, `--reverse`, and `--format text|json`.
- **Formal Verification Kernel (`src/sourcemap/core`)**:
  - Pure integer interval contract package enabled with `options("proof-enabled": true)` and verified in CI by `moon prove src/sourcemap/core` using Z3 (`10/10 goals proved`).
- **Independent External-Parser Verification Suite (`tests/sourcemap_eval`)**:
  - Verifies outputs using real Python `json`, PyYAML, and Node.js `JSON.parse` across 24 syntax-preservation configs, 32 UTF-16/UTF-8 diagnostic queries, and 10 adversarial rejection cases.
- **WASM Playground Dual-Pane Diagnostic Traceability**:
  - Added `redact_with_map_json`, `locate_view_span_json`, `locate_view_line_col_json`, and `restore_with_map_text` WASM exports (`132.5 KB gzip-9`, 0 external requests).
  - Interactive dual-pane synchronized highlighting, syntax mode selector, UTF-16/UTF-8 switch, Map JSON drawer, and rejection test actions.
- **Input-Side Streaming Redactor (`StreamRedactor`)**:
  - Line-framed and multi-line PEM-block-aware `Engine::stream_redactor()` with bounded buffering and shared `Vault` deduplication for JSONL/log streams.
- **Cross-Platform Release Workflow (`.github/workflows/release.yml`)**:
  - Automated Linux x64, macOS arm64, Windows x64 native CLI + WASM-GC release pipeline on `v*` tags.

## [0.1.0] - 2026-12-10

### Added
- Pure MoonBit secret scanning engine (`40` built-in credential rules + `4` PII rules, Gitleaks-compatible TOML loader, Aho-Corasick multi-pattern prefilter, Shannon entropy + allowlist filtering, Base64/URL nested decoding, offline GitHub CRC32 & JWT structural validators).
- Reversible `Vault` & chunk-boundary-safe `StreamRestorer` with tolerant LLM placeholder drift restoration.
- Encrypted-at-rest CLI Vault (`PBKDF2-HMAC-SHA256` + `ChaCha20` + `HMAC-SHA256` Encrypt-then-MAC, OS CSPRNG, mode `0600`, `--delete-vault`).
- Git Unified Diff scanner (`moonleak diff`), SARIF v2.1.0 / JSON / ANSI Text reporters, 240-fixture Gitleaks parity suite, same-host benchmark harness, and 100% offline `wasm-gc` Playground.
- Official full Apache License 2.0 text.
