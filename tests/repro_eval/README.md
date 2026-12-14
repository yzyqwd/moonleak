# External-Program Verification Suite for `moonleak repro` (`tests/repro_eval`)

This directory provides an **independent 20-case external-program verification suite** for MoonLeak's fault-preserving privacy minimal reproducer (`src/repro` + `moonleak repro`).

All minimization (`ddmin`), post-synthesis minimization, relation-lattice search, format-valid synthetic generation, exact exit-code + signature verification, empty-input boundary verification, determinism verification, and two-layer zero-residual auditing run inside the **compiled pure MoonBit native CLI (`cli.exe repro`)**. This Python harness provides 20 heterogeneous external failure oracles (real SQLite, PyYAML, Node.js, and Python validators), performs independent clean-room 2× replay & residual verification, and **independently verifies 1-minimality** by deleting every exported line (including `1 -> 0` empty input) and re-running the external oracle directly.

## Test Matrix (11 Reproducible + 9 Adversarial Rejections)

1. `01_pdf_case_collision`: Email importer case-insensitive index collision (`CaseEq`)
2. `02_pdf_plus_tag_collision`: Email `+tag` normalization index collision (`PlusTagEq`)
3. `03_sqlite_unique_constraint`: Real SQLite `UNIQUE(email)` constraint violation (`ExactEq`)
4. `04_sqlite_fk_cross_record_overdraft`: Real SQLite `PRAGMA foreign_keys = ON` cross-record credit overdraft (`ExactEq`)
5. `05_domain_seat_quota_exceeded`: Multi-tenant per-domain seat quota limit (`DomainEq`)
6. `06_node_token_length_overflow`: Node.js column-width overflow validator (`LengthProfile`)
7. `07_surrogate_emoji_crash`: Non-BMP UTF-16 surrogate pair parser crash (`CharClassProfile`)
8. `08_pyyaml_invalid_port_unrelated_secret`: Real PyYAML invalid port error unrelated to secrets (`[]` — 0 relational leakage)
9. `09_node_negative_retry_with_pii`: Node.js negative retry count with PII email (`[]` — 0 relational leakage)
10. `10_combo_long_email_case_collision`: Compound trigger requiring both case collision AND length > 28 (`[CaseEq, LengthProfile]`)
11. `13_combo_domain3_and_case_orthogonal`: Orthogonal compound trigger requiring >=3 same-domain seats AND case collision (`DomainEq + CaseEq`)
12. `11_REJECT_flaky_oracle`: Non-deterministic oracle alternating pass/fail (must exit 1 with `rejected_flaky`, export no file)
13. `12_REJECT_exact_secret_hash_unreproducible`: Failure hard-coupled to SHA-256 of an exact original email (must exit 1 with `rejected_unreproducible`, export no file)
14. `14_REJECT_diff_exit_code_same_word`: Original fails with `exit=13` while candidate fails with `exit=11` printing the same broad word `"ERROR"` (must reject, never conflate exit codes)
15. `15_REJECT_no_expect_sig_same_exit1_diff_err`: `--expect-sig` omitted; both fail with `exit=1` but print distinct error types `CaseCollisionError` vs `FormatError` (normalized error-line fingerprinting must reject)
16. `16_REJECT_empty_input_also_fails`: Oracle fails identically even on empty `""` input (must exit 1 with `rejected_empty_input_fails`, never export a vacuous 1-line sample)
17. `17_REJECT_auto_sig_node_footer_diff_err`: Experimental `--auto-sig` on Node.js oracle where both failures exit 1 and end with `Node.js v22.14.0` footer (`TypeError` vs `SyntaxError`; must skip footer and reject `rejected_unreproducible`)
18. `18_REJECT_auto_sig_quoted_errcode_diff`: Experimental `--auto-sig` on Python oracle where both failures exit 1 with distinct error codes and quoted field names (`ERR_101 KeyError: 'tenant_secret_index'` vs `ERR_202 KeyError: 'synthetic_domain_rejected'`; must reject `rejected_unreproducible`)
19. `19_REJECT_missing_expect_sig_cli_guard`: Neither `--expect-sig` nor `--auto-sig` supplied; CLI must refuse up front with exit 2 and export no file
20. `20_REJECT_auto_sig_multiline_generic_tail`: Experimental `--auto-sig` on multi-line error output sharing generic trailing line `Validation failed` (`INVALID_PORT\nValidation failed` vs `MISSING_HEADER\nValidation failed`; multi-line fingerprint must reject `rejected_unreproducible`)

## How to Run

```bash
moon build --target native --release cmd/cli
python tests/repro_eval/eval_repro.py
```

## Known Scope & Limitations

- Supports line/record-level `ddmin` minimization (JSONL, YAML, log/config lines) and 6 generic relation predicates (`exact_eq`, `case_eq`, `plus_tag_eq`, `domain_eq`, `length_profile`, `char_class_profile`) plus arbitrary combinations discovered via greedy relation minimization.
- Failures depending on cryptographic hashes or unmodeled secret-specific semantics are explicitly rejected (`rejected_unreproducible`) rather than fabricating misleading samples or leaking original values.
