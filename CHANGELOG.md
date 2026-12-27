# Changelog

All notable changes to **MoonLeak** are documented in this file.

## [Unreleased]

## [0.3.2] - 2026-12-27

### Fixed
- **MoonBit `moonc v1.0.0-rc3` Compatibility**:
  - Updated all abstract public structs with private-only fields (`Engine`, `Automaton`, `Scanner`, `Vault`, `StreamRestorer`) to idiomatic `struct` syntax, resolving `moonc v1.0.0-rc3` warning `[0102]` (`pub_struct_all_private`) with zero warnings under `moon check --deny-warn`.
  - Regenerated all `.mbti` interface files and verified full dual-target tests (`259/259`), `moon prove` + Z3 (`12/12`), external parser / `repro` / integration verification suites, and `wasm-gc` Playground core on `moonc v1.0.0-rc3+59b6157b9`.

## [0.3.1] - 2026-12-15

### Fixed
- **Shared Multi-File Vault Deferred Restore (`Vault::fingerprint_for` & `RedactionMap::restore_checked`)**:
  - Added `Vault::fingerprint_for(placeholders)` so each `RedactionMap` cryptographically binds ONLY the placeholder subset referenced by its own segments rather than the entire mutable session `Vault`.
  - Enables deferred batch workflows (`redact A, B, C -> shared Vault -> AI -> restore A, B, C later`) to achieve `ExactSnapshotVerified` across all files even after subsequent files append unrelated entries to the shared `Vault`, while preserving 100% wrong-vault (`R1.1`), AI-edited best-effort (`R1.2`), incomplete-vault, and backward-compatible single-file digest protection.

## [0.3.0] - 2026-12-15

### Added
- **Simplified Single-Import Public API (`yzyqwd/moonleak`)**:
  - Re-exported all core public types (`Finding`, `Vault`, `RedactionMap`, `SyntaxMode`, `Encoding`, `MapOutcome`, `RestoreVerification`, `RedactStrategy`, `RedactPolicy`, `StreamRestorer`, `ReportFormat`, `ScanOptions`, `ReproReport`, etc.) at the root package via `pub using` so downstream MoonBit projects only need a single `import { "yzyqwd/moonleak" }` entry.
  - Added zero-boilerplate top-level helpers (`scan`, `has_secrets`, `scan_diff`, `redact`, `redact_with_map`) backed by lazily cached default engines.
  - Added `Engine::redact_with_vault_and_map` for multi-file packagers (e.g. Repomix) and multi-turn AI coding agents (e.g. Maria) that share one session `Vault` while keeping per-file bidirectional `RedactionMap` traceability.

## [0.2.0] - 2026-12-15

### Added
- **Bidirectional UTF-8 / UTF-16 Coordinate Mapping (`src/sourcemap`)**:
  - `RedactionMap`, `LineTable`, `TextSpan`, `MapSegment`, and `MapOutcome` with exact offset and 1-based `(line, column)` mapping in both UTF-16 code units (JS/LSP/MoonBit `String`) and UTF-8 bytes (Rust/Python/compilers).
  - Multiline folding (e.g., PEM private key blocks) and CRLF/LF preservation.
  - Strict boundary validation and explicit rejection (`InsideRedacted`, `SpansRedacted`, `InvalidBoundary` on UTF-16 surrogate splits, UTF-8 multi-byte splits, CRLF `\r\n` splits, and unverified interior non-ASCII offsets without snapshot text, `OutOfBounds`, and `VersionMismatch` via SHA-256 snapshot digests) guaranteeing **0 silent misalignments**.
  - `RedactionMap` JSON serialization never persists raw original secrets, binds a SHA-256 `vault_digest` fingerprint (`Vault::fingerprint()`) to block wrong vaults even under colliding placeholder names, and strictly validates structural invariants (`LineTable` monotonicity, segment monotonicity/bounds, and `Unchanged` UTF-16/UTF-8 length invariants) upon deserialization.
- **Document-Level Multiline JSON & YAML Syntax-Preserving Redaction (`src/sourcemap/syntax.mbt`)**:
  - `--syntax <plain|json|yaml|auto>` on `moonleak redact` and `Engine::redact_with_map`.
  - Document-level multiline YAML state tracking covering unquoted values, anchors/tags, multiline plain-scalar continuations, multiline double/single-quoted strings, multiline flow mappings/sequences, mid-scalar secrets in flow collections, and YAML block scalars (`|`, `|-`, `|2`, `>`) across blank lines and nested indents; extends JSON escaped `\n` PEM spans cleanly.
  - Lossless `moonleak restore --map <map.json> --vault <vault.json>` enforces a 3-state verification contract (`ExactSnapshotVerified` vs `EditedBestEffort` vs `Rejected`): `--delete-vault` strictly requires a verifiable `--map` AND exact unmodified snapshot match (preserving vaults during AI-edited best-effort restores or missing-map calls), while verified exact restores and bare env-var names like `MOONLEAK_VAULT_KEY` never trigger false-positive placeholder rejections.
- **Diagnostic Traceability CLI (`moonleak locate`)**:
  - Bidirectional mapping via `--line/--col` or `--offset/--end-offset`, `--encoding utf16|utf8`, `--view`/`--orig` snapshot digest check, `--reverse`, and `--format text|json`.
- **Formal Verification Kernel (`src/sourcemap/core`)**:
  - Pure integer interval contract package enabled with `options("proof-enabled": true)` and verified in CI by `moon prove src/sourcemap/core` using Z3 (`12/12 goals proved`, including binary-search left-pruning soundness and 0-orig-length syntax-quote shift).
- **Independent External-Parser Verification Suite (`tests/sourcemap_eval`)**:
  - Verifies outputs using real Python `json`, PyYAML, and Node.js `JSON.parse` across 39 syntax-preservation configs (including multiline YAML & red-team holdouts), 36 UTF-16/UTF-8 diagnostic queries, 14 adversarial boundary rejection cases (incl. no-snapshot non-ASCII & CRLF splits), and 8 wrong-vault/`--delete-vault`/R7 safety checks.
- **Fault-Preserving Privacy Minimal Reproducer (`src/repro`, `moonleak repro`, `tests/repro_eval`)**:
  - Pure MoonBit memoized `ddmin` minimizer + strictly orthogonal 6-relation lattice minimal-relation-set synthesizer + post-synthesis re-minimization + two-layer zero-residual privacy audit (including email `+tag` & JSON-escaped fields).
  - Hardened error anti-conflation (`--expect-sig <regex>` required by default for reliable reproduction; opt-in experimental `--auto-sig` combining all non-noise diagnostic lines while skipping `Node.js v...` footers and preserving error codes, quoted field names, and JSON error tags; exact exit-code enforcement; `--forbid-sig <regex>`; UTF-16 surrogate sanitization), vacuous empty-input failure rejection (`rejected_empty_input_fails`), and strict `1->0` 1-minimality verification.
  - Verified in CI by `tests/repro_eval/eval_repro.py` running compiled native `cli.exe repro` against 20 heterogeneous external programs (SQLite, PyYAML, Node.js, Python validators: `11/11` clean-room pass vs `0/11` plain redaction, `11/11` **independently verified** 1-minimal in clean room, `9/9` exact-status rejections, `0` original residuals).
- **WASM Playground Dual-Pane Diagnostic Traceability**:
  - Added `redact_with_map_json`, `locate_view_span_json`, `locate_view_line_col_json`, and `restore_with_map_text` WASM exports (`134.7 KB gzip-9`, 0 external requests).
  - Interactive dual-pane synchronized highlighting, syntax mode selector, UTF-16/UTF-8 switch, Map JSON drawer, and rejection test actions.
- **Input-Side Streaming Redactor (`StreamRedactor`)**:
  - Line-framed and multi-line PEM-block-aware `Engine::stream_redactor()` with strict bounded-memory rejection (`LineTooLong` / `BlockTooLong`, never leaking truncated raw fragments) and shared `Vault` deduplication.
- **Cross-Platform Release Workflow (`.github/workflows/release.yml`)**:
  - Automated Linux x64, macOS arm64, Windows x64 native CLI + WASM-GC release pipeline with SHA-256 checksums on `v*` tags (explicitly passing `GH_REPO` so `gh release create` works without repository checkout).

### Known Limitations (v0.2.0)
- **Mapless `restore`**: Restoring without `--map <map.json>` cannot cryptographically distinguish two different files whose redacted outputs share identical placeholder templates (e.g. `{{MOONLEAK_PII_EMAIL_1}}`). While `--delete-vault` is strictly blocked without a verified `--map` (preventing accidental vault deletion), always pass `--map <map.json>` whenever verified ownership restoration is required.
- **`repro --auto-sig`**: Explicit `--expect-sig <regex>` is required by default for reliable fault reproduction; `--auto-sig` is an opt-in experimental mode.

## [0.1.0] - 2026-12-10

### Added
- Pure MoonBit secret scanning engine (`40` built-in credential rules + `4` PII rules, Gitleaks-compatible TOML loader, Aho-Corasick multi-pattern prefilter, Shannon entropy + allowlist filtering, Base64/URL nested decoding, offline GitHub CRC32 & JWT structural validators).
- Reversible `Vault` & chunk-boundary-safe `StreamRestorer` with tolerant LLM placeholder drift restoration.
- Encrypted-at-rest CLI Vault (`PBKDF2-HMAC-SHA256` + `ChaCha20` + `HMAC-SHA256` Encrypt-then-MAC, OS CSPRNG, mode `0600`, `--delete-vault`).
- Git Unified Diff scanner (`moonleak diff`), SARIF v2.1.0 / JSON / ANSI Text reporters, 240-fixture Gitleaks parity suite, same-host benchmark harness, and 100% offline `wasm-gc` Playground.
- Official full Apache License 2.0 text.
