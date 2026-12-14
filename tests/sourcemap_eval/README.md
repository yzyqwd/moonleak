# External-Parser Verification Suite (`tests/sourcemap_eval`)

This directory provides an **independent, reproducible external-oracle test suite** for MoonLeak's syntax-preserving redaction (`--syntax`) and bidirectional UTF-8 / UTF-16 coordinate mapping (`--map`, `locate`, `restore --map`).

Instead of trusting MoonLeak's own unit tests alone, all outputs are fed into three real third-party parsers:

- **Python `json` (`json.loads` / `JSONDecodeError`)**
- **PyYAML (`yaml.safe_load` / `YAMLError`)**
- **Node.js `JSON.parse`**

## What It Measures

1. **Syntax-Preserving Redaction & Type Integrity (32 YAML/JSON cases, including red-team holdout edge cases)**:
   - Compares `--syntax plain` vs `--syntax yaml|json|auto` across unquoted YAML values, YAML anchors/aliases (`&k` / `*k`), explicit tags (`!!str`), YAML flow lists & mappings, YAML inline comments, compound unquoted scalars with trailing text or multiple secrets, YAML PEM block scalars (`|` / `|-` / `|2 # comment` / `>`), JSON strings with escaped `\n` PEM blocks / `\\` / `\uXXXX`, CJK + 4-byte Emoji, CRLF, and `placeholder` / `mask` / `partial` strategies.
   - Verifies that redacted output still parses cleanly and that redacted fields retain string type (preventing PyYAML `ConstructorError: found unhashable key` on `{{...}}` and silent string-to-list type mutation on `[REDACTED:...]`).
   - Verifies **zero raw secret leakage** inside serialized `RedactionMap` JSON.
   - Verifies **100% byte-for-byte lossless restoration** via `moonleak restore --vault ... --map ...` (stripping syntax-added outer quotes, including 0-orig-length compound-scalar quote wrappers).

2. **Diagnostic Coordinate Traceability (18 broken/schema-invalid docs × 2 encodings = 36 queries)**:
   - Extracts real parser error locations (`JSONDecodeError.pos`, `YAMLError.problem_mark.index`) and schema-error token spans directly from the external parsers (including trailing tokens inside compound quoted YAML scalars).
   - Compares naive coordinate reuse on the original document against `moonleak locate --map ... --view ... --encoding utf16|utf8`, checking exact `(offset, line, column)` recovery, exact text-slice equality, and reverse `--reverse` round-trip fidelity (**0 silent misalignments**).

3. **Strict Boundary Rejection (10 adversarial queries)**:
   - Confirms `moonleak locate` explicitly rejects (`exit 1` with structured status JSON) points/spans inside redacted placeholders, cross-boundary spans, UTF-16 surrogate-pair splits, UTF-8 multi-byte character splits, reversed spans, out-of-bounds coordinates, and stale tampered snapshots (`version_mismatch`).

## Known Limitations & Formal Trust Boundary (TCB)

- **Limited Syntax Preservation Scope**: `--syntax yaml` intentionally covers single-line plain/quoted/flow scalars and standard YAML 1.2 block scalars (`|`/`>` with optional chomping/indent indicators and comments). Multi-line plain scalar continuations spanning multiple newlines, or unquoted compound scalars whose trailing suffix contains literal `"` or `\`, are conservatively left unquoted rather than rewriting arbitrary YAML ASTs.
- **Formal Verification TCB (`src/sourcemap/core`)**: `moon prove src/sourcemap/core` (12 goals proved by Z3 in CI) formally establishes point/span round-trip identity, span length preservation, monotonicity, binary-search left-pruning soundness, 0-orig-length syntax-quote offset shift, and zero-silent-misalignment classification. It does **not** prove scanner recall over arbitrary unknown secret formats — scanner accuracy is validated separately via the 240-fixture Gitleaks parity suite.

## How to Run

```bash
moon build --target native --release cmd/cli
python tests/sourcemap_eval/eval_sourcemap.py
```

All synthetic test credentials are constructed dynamically at runtime — this suite contains zero hardcoded raw secret literals and passes `moonleak scan . --fail-on-leak`.
