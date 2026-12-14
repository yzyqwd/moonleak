# External-Parser Verification Suite (`tests/sourcemap_eval`)

This directory provides an **independent, reproducible external-oracle test suite** for MoonLeak's syntax-preserving redaction (`--syntax`) and bidirectional UTF-8 / UTF-16 coordinate mapping (`--map`, `locate`, `restore --map`).

Instead of trusting MoonLeak's own unit tests alone, all outputs are fed into three real third-party parsers:

- **Python `json` (`json.loads` / `JSONDecodeError`)**
- **PyYAML (`yaml.safe_load` / `YAMLError`)**
- **Node.js `JSON.parse`**

## What It Measures

1. **Syntax-Preserving Redaction & Type Integrity (24 YAML/JSON cases)**:
   - Compares `--syntax plain` vs `--syntax yaml|json|auto` across unquoted YAML values, YAML sequences, YAML inline comments, YAML flow mappings, YAML PEM block scalars (`|` / `|-`), JSON strings with escaped `\n` PEM blocks, CJK + 4-byte Emoji, CRLF, and `placeholder` / `mask` / `partial` strategies.
   - Verifies that redacted output still parses cleanly and that redacted fields retain string type (preventing PyYAML `ConstructorError: found unhashable key` on `{{...}}` and silent string-to-list type mutation on `[REDACTED:...]`).
   - Verifies **zero raw secret leakage** inside serialized `RedactionMap` JSON.
   - Verifies **100% byte-for-byte lossless restoration** via `moonleak restore --vault ... --map ...` (stripping syntax-added outer quotes).

2. **Diagnostic Coordinate Traceability (16 broken/schema-invalid docs × 2 encodings = 32 queries)**:
   - Extracts real parser error locations (`JSONDecodeError.pos`, `YAMLError.problem_mark.index`) and schema-error token spans directly from the external parsers.
   - Compares naive coordinate reuse on the original document against `moonleak locate --map ... --view ... --encoding utf16|utf8`, checking exact `(offset, line, column)` recovery, exact text-slice equality, and reverse `--reverse` round-trip fidelity (**0 silent misalignments**).

3. **Strict Boundary Rejection (10 adversarial queries)**:
   - Confirms `moonleak locate` explicitly rejects (`exit 1` with structured status JSON) points/spans inside redacted placeholders, cross-boundary spans, UTF-16 surrogate-pair splits, UTF-8 multi-byte character splits, reversed spans, out-of-bounds coordinates, and stale tampered snapshots (`version_mismatch`).

## How to Run

```bash
moon build --target native --release cmd/cli
python tests/sourcemap_eval/eval_sourcemap.py
```

All synthetic test credentials are constructed dynamically at runtime — this suite contains zero hardcoded raw secret literals and passes `moonleak scan . --fail-on-leak`.
