# MoonLeak Ecosystem Integration Prototypes

This directory contains **standalone, runnable MoonBit modules** that consume the published Mooncakes package [`yzyqwd/moonleak@0.3.0`](https://mooncakes.io/docs/yzyqwd/moonleak) via a **single import** (`"yzyqwd/moonleak"`), paired with an independent external verification & benchmark harness (`verify_integrations.py`).

Both prototypes are designed to demonstrate measurable, real-world value for existing MoonBit AI-developer tools—not synthetic unit tests.

## Quick Reproduction

Prerequisites: `moon` CLI + Python 3 with PyYAML (`pip install pyyaml`).

```bash
python examples/integrations/verify_integrations.py
```

The harness automatically:
1. Checks (`--deny-warn`) and builds (`--release --target native`) both standalone Mooncakes modules.
2. Runs both native binaries and validates every assertion in their structured JSON output.
3. Independently parses every exported YAML/JSON file with **Python `json` + PyYAML 6.0.3** (`yaml.safe_load`) to verify syntax validity and type preservation.
4. Independently audits all outbound/redacted payloads for **0 raw secret residuals**.
5. Measures 5-run median release-binary wall-clock latency.

---

## Prototype 1: `moon_repomix_redactor` (vs. `Delthin/moon-repomix@0.7.0`)

- **Directory**: [`examples/integrations/moon_repomix_redactor/`](moon_repomix_redactor/)
- **Dependencies**: Compiles directly against **real upstream `Delthin/moon_repomix@0.7.0`** and **`yzyqwd/moonleak@0.3.0`** from Mooncakes.io.
- **Problem Addressed**:
  - Stock `moon-repomix` (`src/screen.mbt`) drops the **entire file** (`Skipped("SecurityFinding")`) on any detection, stripping vital application/deploy configs from the LLM context bundle.
  - Its scanner (`moon_scrub@0.5.2`) also misses nested Base64 Kubernetes secrets (`k8s/secret_b64.yaml`) and modern AI provider tokens (`hf_`, `gsk_`), leaking them into the packed prompt.
  - Naive plain-text redaction (`syntax=Plain`) breaks unquoted YAML configs (`found unhashable key` in PyYAML 6.0.3).
- **Measured Results** (9-file realistic repo, 6 secret files, 12 raw secrets, 8 structured configs; Python 3.13.3 + PyYAML 6.0.3):

| Metric | Upstream `Delthin/moon_repomix@0.7.0` | Plain Redaction (`syntax=Plain`) | Integrated `yzyqwd/moonleak@0.3.0` (`syntax=Auto` + Shared Vault) |
| :--- | ---: | ---: | ---: |
| Secret Files Detected | 4 / 6 (66.7%) | 6 / 6 (100%) | **6 / 6 (100%)** |
| Raw Secrets Leaked to LLM Bundle | 3 / 12 | 0 / 12 | **0 / 12** |
| Config Files Dropped Whole | 4 / 8 | 0 / 8 | **0 / 8** |
| Structured Configs Valid in PyYAML 6.0.3 & `json` | 2 / 8 safe-retained | 4 / 8 (4 YAML crashed!) | **8 / 8 (100%)** |
| Clean File False Positives | 0 / 3 | 0 / 3 | **0 / 3** |
| Lossless `ExactSnapshotVerified` Restore | N/A | N/A | **9 / 9 (100%)** |
| Cross-File Shared Placeholder Reuse | N/A | N/A | **Yes** (12 occurrences → 11 Vault entries) |
| Multiline PEM Line-Shift Recovery | N/A | N/A | **Yes** (view line → orig line 8) |
| Release Binary End-to-End Median (all 3 modes) | — | — | **27.08 ms** |

---

## Prototype 2: `maria_privacy_guard` (`moonbitlang/maria` Tool Middleware)

- **Directory**: [`examples/integrations/maria_privacy_guard/`](maria_privacy_guard/)
- **Dependencies**: Single Mooncakes import `"yzyqwd/moonleak@0.3.0"` (+ `moonbitlang/x`).
- **Integration Boundary**: Matches `moonbitlang/maria`'s `Agent::execute_tool` (`agent/agent_tool.mbt:80-115`) and `@tool.Tool` (`tool/tool.mbt`) without invasive edits to the agent core.
- **Problem Addressed**:
  - In stock Maria, `read_file` and `execute_command` results flow unmodified into `@ai.tool_message` (sent to OpenAI/OpenRouter APIs) and `PostToolCall` event traces.
  - Arbitrary chunked stdout can slice credentials mid-token; PEM collapsing shifts line numbers referenced by the LLM; LLM edits often introduce whitespace/case drift into placeholders (`{{ moonleak_openai_api_key_1 }}`).
- **Measured Results** (5-turn realistic agent debugging session, 5 workspace secrets; Python 3.13.3 + PyYAML 6.0.3):

| Metric | Stock `maria` Tool Flow | `maria` + `PrivacyGuard` (`yzyqwd/moonleak@0.3.0`) |
| :--- | ---: | ---: |
| Outbound Secrets Leaked to LLM API | 5 / 5 (100%) | **0 / 5 (0%)** |
| Secrets Leaked to `PostToolCall` Event Log | 5 / 5 (100%) | **0 / 5 (0%)** |
| 17-Byte Chunked `execute_command` Stdout Leaks | 2 / 2 | **0 / 2** (9 chunks) |
| Outbound Configs Valid in PyYAML 6.0.3 & `json` | — | **2 / 2 (100%)** |
| PEM-Shifted Diagnostic Line Recovery | Shifted (Line 6) | **Exact Disk Line 9** |
| Drifted `replace_in_file` Disk Restoration (`timeout: 60`) | N/A | **Pass** (tolerates whitespace/case drift, 0 residuals) |
| Exact `write_to_file` Disk Restoration (`retries: 5`) | N/A | **Pass** (byte-exact + PyYAML/JSON valid) |
| 5-Char Token-Stream Restoration (`StreamRestorer`) | N/A | **Pass** (2 / 2 placeholders restored) |
| Release Binary End-to-End Median (5-turn session) | — | **25.22 ms** |
