# MoonLeak Ecosystem Integration Prototypes

This directory contains **standalone, runnable MoonBit modules** that consume the published Mooncakes package [`yzyqwd/moonleak@0.3.1`](https://mooncakes.io/docs/yzyqwd/moonleak) via a **single import** (`"yzyqwd/moonleak"`), paired with an independent external verification & benchmark harness ([`verify_integrations.py`](verify_integrations.py)).

## Quick Reproduction

Prerequisites: `moon` CLI + Python 3 with PyYAML (`pip install pyyaml`).

```bash
python examples/integrations/verify_integrations.py
```

The harness automatically:
1. Checks (`--deny-warn`) and builds (`--release --target native`) both standalone Mooncakes modules.
2. Runs both native binaries and validates every assertion in their structured JSON output.
3. Independently audits the **actual final packed bundles** produced by upstream `Delthin/moon_repomix@0.7.0` (`@repomix.pack()`) and validates every exported YAML/JSON file with **Python `json` + PyYAML 6.0.3** (`yaml.safe_load`).
4. Verifies **deferred batch restore** (`restore_checked` against the final expanded shared `Vault` *after* all files/turns finish redacting) and 5-run median release-binary latency.

---

## Prototype 1: `moon_repomix_redactor` (Real Upstream `Delthin/moon-repomix@0.7.0` Full `pack()` Pipeline)

- **Directory**: [`examples/integrations/moon_repomix_redactor/`](moon_repomix_redactor/)
- **Verification Scope**: **Real end-to-end upstream execution**. Compiles directly against **`Delthin/moon_repomix@0.7.0`** and **`yzyqwd/moonleak@0.3.1`** from Mooncakes.io, materializes a 9-file synthetic repository on disk, loads `moon_repomix`'s bundled `tokenizer-o200k_base.tiktoken`, and executes the full `@repomix.pack(options, runtime)` pipeline twice (once on the unmodified repo, once on the MoonLeak-redacted repo with upstream security checks still enabled).
- **Respecting Upstream Design Tradeoffs**: `Delthin/moon-repomix`'s `SECURITY.md` deliberately adopts a conservative fail-closed default (excluding entire files upon detection). This prototype evaluates an **opt-in** local redaction mode—leaving default whole-file exclusion intact—for users who want to retain structured YAML/JSON configs safely inside LLM context bundles.
- **Measured Results — End-to-End Full `@repomix.pack()` Comparison** (9-file synthetic repo: 6 secret files, 10 unique raw secrets, 8 structured configs):

| Metric | Upstream `Delthin/moon_repomix@0.7.0` (`@repomix.pack()`, default) | Opt-in `yzyqwd/moonleak@0.3.1` (`syntax=Auto`) + Full `@repomix.pack()` |
| :--- | ---: | ---: |
| Files Included in Final Packed Bundle | 5 / 9 (4 excluded with `SecurityFinding`) | **9 / 9 (0 skipped, 0 upstream findings)** |
| Unique Raw Secrets Present in Final Bundle | 3 / 10 (`k8s/secret_b64.yaml`, `hf_`, `gsk_`) | **0 / 10** (verified externally on bundle text) |
| Clean File False Positives | 0 / 3 | **0 / 3** |
| **Deferred Batch Restore** (final expanded shared `Vault`) | N/A | **9 / 9 (`ExactSnapshotVerified`)** |
| Deferred AI-Edited Restore & Wrong-Vault Rejection | N/A | **`EditedBestEffort` OK · Wrong Vault Rejected** |
| Cross-File Shared Placeholder & PEM Line Recovery | N/A | **Pass** (11 Vault entries; view line → orig line 8) |
| Release Binary Median (2× full `pack()` + tokenizer + checks) | — | **165.83 ms** |

- **Separate External-Parser Check — Plain vs. Syntax-Preserving Redaction** (8 redacted configs parsed directly by Python 3.13.3 `json` + PyYAML 6.0.3; note: the `syntax=Plain` baseline is evaluated only on parser validity and is *not* run through a third `@repomix.pack()` pass):

| Parser Verification Metric | Plain Redaction (`syntax=Plain`) | MoonLeak Syntax-Preserving (`syntax=Auto`) |
| :--- | ---: | ---: |
| Structured Configs Valid & Type-Safe in PyYAML 6.0.3 & `json` | 4 / 8 (4 unquoted YAML crashed with `found unhashable key`) | **8 / 8 (100%)** |
| External Zero-Leak Residuals Across All 8 Exported Configs | 0 | **0** |

---

## Prototype 2: `maria_privacy_guard` (Standalone Contract-Aligned Middleware Prototype)

- **Directory**: [`examples/integrations/maria_privacy_guard/`](maria_privacy_guard/)
- **Verification Scope (Important Boundary)**: Because `moonbitlang/maria` is not published as a Mooncakes library package, this module **does NOT compile or execute the upstream Maria binary directly**. Instead, it is a **standalone, contract-aligned middleware prototype** consuming published `"yzyqwd/moonleak@0.3.1"` via a single import and modeling the single shared `rendered` tool-output channel observed in `moonbitlang/maria`'s `agent/agent_tool.mbt:80-115` (where one `rendered` string flows into both `PostToolCall` and `@ai.tool_message`). End-to-end validation inside an actual Maria build remains a separate integration step if maintainers express interest.
- **Measured Prototype Results** (synthetic 5-turn tool workflow, 5 synthetic secrets; Python 3.13.3 + PyYAML 6.0.3):

| Prototype Metric | Unredacted Synthetic `rendered` Channel | Guarded by `PrivacyGuard` (`yzyqwd/moonleak@0.3.1`) |
| :--- | ---: | ---: |
| Synthetic Secrets in `rendered` Outbound Payload | 5 / 5 | **0 / 5** (incl. 9× 17-byte stdout chunks) |
| Outbound YAML/JSON Valid in PyYAML 6.0.3 & `json` | — | **2 / 2 (100%)** |
| **Deferred Multi-Turn Restore** (after later turns expand `Vault`) | N/A | **2 / 2 (`ExactSnapshotVerified`)** |
| PEM-Collapsed Diagnostic Line Recovery | Shifted (Line 6) | **Exact Disk Line 9** |
| Drifted `replace_in_file` & Exact `write_to_file` Disk Restore | N/A | **2 / 2 valid in PyYAML/`json`, 0 residuals** |
| 5-Char Token-Stream Restoration (`StreamRestorer`) | N/A | **2 / 2 placeholders restored** |
| Release Binary End-to-End Median (5-turn synthetic harness) | — | **26.55 ms** |
