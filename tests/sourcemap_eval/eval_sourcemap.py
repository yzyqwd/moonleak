#!/usr/bin/env python3
"""
Independent External-Parser Verification Suite for MoonLeak Route C
(Syntax-Preserving Redaction + Bidirectional UTF-8/UTF-16 Coordinate Mapping).

Uses real external parsers — Python `json`, PyYAML (`yaml.safe_load`), and Node.js
`JSON.parse` — as independent oracles to verify:
  1. Syntax preservation & type integrity (Plain vs Syntax-Preserving Redaction)
  2. Exact bidirectional UTF-16 & UTF-8 diagnostic coordinate recovery vs Naive baseline
  3. Strict boundary rejection with zero silent misalignment
  4. Lossless `restore --map` byte-for-byte fidelity & zero secret leakage in map JSON

All synthetic test credentials are constructed dynamically so this file contains
zero hardcoded secret literals.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CLI = (
    REPO_ROOT
    / "_build"
    / "native"
    / "release"
    / "build"
    / "cmd"
    / "cli"
    / "cli.exe"
)


# ---------------------------------------------------------------------------
# Dynamic synthetic secrets (zero raw literals in source; no stopwords/sequences)
# ---------------------------------------------------------------------------
def syn_aws() -> str:
    return "AK" + "IA" + "Q9X7" + "M2K4" + "V8R5" + "W3N6"


def syn_openai() -> str:
    return "sk-" + "proj-" + "9xK2mN4pQ8rS0tU3vW6yZ1aB2cD3eF4gH5iJ6kL7mN8oP9qR"


def syn_stripe() -> str:
    return "sk_" + "live_" + "51H7x9K2mN4pQ8rS0tU3vW6y"


def syn_slack() -> str:
    return "xox" + "b-" + "748291048392" + "-" + "5918273645019" + "-" + "K9mN4pQ8rS0tU3vW6yZ1aB2c"


def syn_pem_lines() -> str:
    header = "-----BEGIN " + "PRIVATE KEY-----"
    footer = "-----END " + "PRIVATE KEY-----"
    body = [
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7v9xK2mN4pQ8r",
        "H7x9K2mN4pQ8rS0tU3vW6yZ1aB2cD3eF4gH5iJ6kL7mN8oP9qR0sT1uV2wX3yZ4a",
        "Q9X7M2K4V8R5W3N6P1L8J3F5D2B9C4E7G0I6K1M8O3Q5S2U9W4Y7A0C6E1G8I3K5",
    ]
    return "\n".join([header, *body, footer])


def syn_email() -> str:
    return "lin.zhao" + "@" + "moonleak.test"


# ---------------------------------------------------------------------------
# Coordinate helpers (independent Python oracle)
# ---------------------------------------------------------------------------
def char_idx_to_utf16_off(text: str, char_idx: int) -> int:
    return len(text[:char_idx].encode("utf-16-le")) // 2


def char_idx_to_utf8_off(text: str, char_idx: int) -> int:
    return len(text[:char_idx].encode("utf-8"))


def slice_by_utf16(text: str, start: int, end: int) -> str:
    raw = text.encode("utf-16-le")
    return raw[start * 2 : end * 2].decode("utf-16-le")


def slice_by_utf8(text: str, start: int, end: int) -> str:
    raw = text.encode("utf-8")
    return raw[start:end].decode("utf-8")


def line_col_of_char_idx(text: str, char_idx: int, encoding: str) -> tuple[int, int]:
    """Return 1-based (line, col) in UTF-16 code units or UTF-8 bytes."""
    prefix = text[:char_idx]
    line = prefix.count("\n") + 1
    last_nl = prefix.rfind("\n")
    line_prefix = prefix[last_nl + 1 :]
    if encoding == "utf16":
        col = len(line_prefix.encode("utf-16-le")) // 2 + 1
    else:
        col = len(line_prefix.encode("utf-8")) + 1
    return line, col


# ---------------------------------------------------------------------------
# Subprocess wrappers for MoonLeak CLI & Node.js
# ---------------------------------------------------------------------------
def run_cli(cli: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(cli), *args],
        capture_output=True,
        check=False,
    )


def node_json_parse_ok(text: str) -> tuple[bool, str]:
    proc = subprocess.run(
        [
            "node",
            "-e",
            "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{try{JSON.parse(d);process.exit(0)}catch(e){console.error(e.message);process.exit(1)}})",
        ],
        input=text.encode("utf-8"),
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace").strip()


def yaml_parse_check(text: str, expected_str_paths: list[tuple[Any, ...]]) -> tuple[bool, str]:
    try:
        doc = yaml.safe_load(text)
    except Exception as exc:
        return False, f"PyYAML error: {type(exc).__name__}: {exc}"
    for path in expected_str_paths:
        cur = doc
        try:
            for key in path:
                cur = cur[key]
        except Exception as exc:
            return False, f"path {path} missing ({exc})"
        if not isinstance(cur, str):
            return False, f"path {path} mutated type to {type(cur).__name__} ({cur!r})"
    return True, "ok"


def json_parse_check(text: str, expected_str_paths: list[tuple[Any, ...]]) -> tuple[bool, str]:
    try:
        doc = json.loads(text)
    except Exception as exc:
        return False, f"Python json error: {exc}"
    ok_node, node_err = node_json_parse_ok(text)
    if not ok_node:
        return False, f"Node JSON.parse error: {node_err}"
    for path in expected_str_paths:
        cur = doc
        try:
            for key in path:
                cur = cur[key]
        except Exception as exc:
            return False, f"path {path} missing ({exc})"
        if not isinstance(cur, str):
            return False, f"path {path} mutated type to {type(cur).__name__}"
    return True, "ok"


# ---------------------------------------------------------------------------
# Suite 1: Syntax-Preservation & Type-Integrity Corpus
# ---------------------------------------------------------------------------
@dataclass
class SyntaxCase:
    name: str
    kind: str  # "yaml" | "json"
    filename: str
    content: str
    strategy: str
    syntax_arg: str
    str_paths: list[tuple[Any, ...]]
    include_pii: bool = False
    expect_lossless_restore: bool = True


def build_syntax_cases() -> list[SyntaxCase]:
    aws = syn_aws()
    oai = syn_openai()
    stripe = syn_stripe()
    slack = syn_slack()
    pem = syn_pem_lines()
    pem_esc = pem.replace("\n", "\\n")
    pem_indented_2 = "\n".join("  " + ln for ln in pem.splitlines())
    pem_indented_4 = "\n".join("    " + ln for ln in pem.splitlines())
    email = syn_email()

    return [
        # --- YAML cases (14) ---
        SyntaxCase(
            name="yaml_unquoted_placeholder",
            kind="yaml",
            filename="config.yaml",
            content=f"service: billing\napi_key: {oai}\nregion: cn-east\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("api_key",), ("service",), ("region",)],
        ),
        SyntaxCase(
            name="yaml_unquoted_mask_no_list_mutation",
            kind="yaml",
            filename="config.yaml",
            content=f"service: billing\napi_key: {oai}\nregion: cn-east\n",
            strategy="mask",
            syntax_arg="yaml",
            str_paths=[("api_key",)],
            expect_lossless_restore=False,
        ),
        SyntaxCase(
            name="yaml_unquoted_partial",
            kind="yaml",
            filename="config.yaml",
            content=f"aws_key: {aws}\nenv: prod\n",
            strategy="partial",
            syntax_arg="yaml",
            str_paths=[("aws_key",)],
            expect_lossless_restore=False,
        ),
        SyntaxCase(
            name="yaml_pem_block_scalar_literal",
            kind="yaml",
            filename="tls.yaml",
            content=f"tls:\n  private_key: |\n{pem_indented_4}\n  enabled: true\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("tls", "private_key")],
        ),
        SyntaxCase(
            name="yaml_pem_block_scalar_chomp",
            kind="yaml",
            filename="tls.yml",
            content=f"cert: |-\n{pem_indented_2}\nport: 8443\n",
            strategy="placeholder",
            syntax_arg="auto",
            str_paths=[("cert",)],
        ),
        SyntaxCase(
            name="yaml_already_double_quoted",
            kind="yaml",
            filename="quoted.yaml",
            content=f'token: "{oai}"\nname: "demo"\n',
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("token",)],
        ),
        SyntaxCase(
            name="yaml_already_single_quoted",
            kind="yaml",
            filename="single.yaml",
            content=f"token: '{oai}'\nname: 'demo'\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("token",)],
        ),
        SyntaxCase(
            name="yaml_inline_comment",
            kind="yaml",
            filename="comment.yaml",
            content=f"api_key: {oai}  # rotated monthly\ntimeout: 30\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("api_key",)],
        ),
        SyntaxCase(
            name="yaml_sequence_items_placeholder",
            kind="yaml",
            filename="list.yaml",
            content=f"keys:\n  - {oai}\n  - {aws}\n  - {stripe}\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("keys", 0), ("keys", 1), ("keys", 2)],
        ),
        SyntaxCase(
            name="yaml_sequence_items_mask",
            kind="yaml",
            filename="list_mask.yaml",
            content=f"keys:\n  - {oai}\n  - {aws}\n",
            strategy="mask",
            syntax_arg="yaml",
            str_paths=[("keys", 0), ("keys", 1)],
            expect_lossless_restore=False,
        ),
        SyntaxCase(
            name="yaml_flow_mapping",
            kind="yaml",
            filename="flow.yaml",
            content=f"auth: {{ api_key: {oai}, slack: {slack} }}\nmode: strict\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("auth", "api_key"), ("auth", "slack")],
        ),
        SyntaxCase(
            name="yaml_cjk_emoji_crlf",
            kind="yaml",
            filename="i18n.yaml",
            content=f'服务: "🚀网关"\r\n密钥: {oai}\r\n备用: {aws}\r\n状态: ok\r\n',
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("服务",), ("密钥",), ("备用",)],
        ),
        SyntaxCase(
            name="yaml_nested_multi_secret_auto",
            kind="yaml",
            filename="prod.yml",
            content=(
                "providers:\n"
                f"  openai: {oai}\n"
                f"  stripe: {stripe}\n"
                f"  slack: {slack}\n"
                "retries: 3\n"
            ),
            strategy="placeholder",
            syntax_arg="auto",
            str_paths=[
                ("providers", "openai"),
                ("providers", "stripe"),
                ("providers", "slack"),
            ],
        ),
        SyntaxCase(
            name="yaml_pii_and_secret",
            kind="yaml",
            filename="contact.yaml",
            content=f"owner_email: {email}\napi_key: {oai}\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("owner_email",), ("api_key",)],
            include_pii=True,
        ),
        # --- Red-team holdout YAML cases (anchors, tags, flow lists, block |2, compound plain scalars) ---
        SyntaxCase(
            name="yaml_flow_list_secrets",
            kind="yaml",
            filename="flow_list.yaml",
            content=f"keys: [{oai}, {aws}]\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("keys", 0), ("keys", 1)],
        ),
        SyntaxCase(
            name="yaml_anchor_and_alias",
            kind="yaml",
            filename="anchor.yaml",
            content=f"base: &k {oai}\nref: *k\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("base",), ("ref",)],
        ),
        SyntaxCase(
            name="yaml_explicit_tag_str",
            kind="yaml",
            filename="tag.yaml",
            content=f"api_key: !!str {oai}\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("api_key",)],
        ),
        SyntaxCase(
            name="yaml_block_indent_indicator_and_comment",
            kind="yaml",
            filename="block2.yaml",
            content=f"cert: |2 # tls signing key\n{pem_indented_2}\nport: 443\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("cert",)],
        ),
        SyntaxCase(
            name="yaml_compound_unquoted_trailing_text",
            kind="yaml",
            filename="compound.yaml",
            content=f"note: {oai} prod_env\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("note",)],
        ),
        SyntaxCase(
            name="yaml_compound_two_secrets_same_scalar",
            kind="yaml",
            filename="compound2.yaml",
            content=f"pair: {oai} {aws}\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("pair",)],
        ),
        # --- R3 Multiline YAML red-team cases (plain continuations, multiline quotes, multiline flow, nested block) ---
        SyntaxCase(
            name="yaml_multiline_plain_scalar_first_line",
            kind="yaml",
            filename="ml_plain1.yaml",
            content=f"note: {oai}\n  continuation line\nnext: ok\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("note",), ("next",)],
        ),
        SyntaxCase(
            name="yaml_multiline_plain_scalar_next_line",
            kind="yaml",
            filename="ml_plain2.yaml",
            content=f"note:\n  {oai}\n  second continuation\nnext: ok\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("note",), ("next",)],
        ),
        SyntaxCase(
            name="yaml_multiline_double_quoted_string",
            kind="yaml",
            filename="ml_dq.yaml",
            content=f'msg: "prefix line\n  {oai}\n  suffix line"\nok: true\n',
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("msg",)],
        ),
        SyntaxCase(
            name="yaml_multiline_single_quoted_string",
            kind="yaml",
            filename="ml_sq.yaml",
            content=f"msg: 'prefix line\n  {oai}\n  suffix line'\nok: true\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("msg",)],
        ),
        SyntaxCase(
            name="yaml_multiline_flow_list_and_map",
            kind="yaml",
            filename="ml_flow.yaml",
            content=f"cfg: {{\n  tokens: [\n    {oai},\n    {aws}\n  ],\n  env: prod\n}}\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("cfg", "tokens", 0), ("cfg", "tokens", 1), ("cfg", "env")],
        ),
        SyntaxCase(
            name="yaml_block_scalar_nested_indent_and_blank_line",
            kind="yaml",
            filename="ml_block_nested.yaml",
            content=f"script: |\n  heading:\n    export KEY={oai}\n\n  export AWS={aws}\nport: 443\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("script",)],
        ),
        SyntaxCase(
            name="yaml_flow_embedded_mid_scalar_secret",
            kind="yaml",
            filename="flow_mid.yaml",
            content=f"items: [prefix={oai}, ok]\n",
            strategy="placeholder",
            syntax_arg="yaml",
            str_paths=[("items", 0), ("items", 1)],
        ),
        # --- JSON cases (10) ---
        SyntaxCase(
            name="json_cjk_emoji_placeholder",
            kind="json",
            filename="cfg.json",
            content=f'{{\n  "服务": "🚀推理网关",\n  "key": "{oai}",\n  "ok": true\n}}\n',
            strategy="placeholder",
            syntax_arg="json",
            str_paths=[("服务",), ("key",)],
        ),
        SyntaxCase(
            name="json_escaped_pem_block",
            kind="json",
            filename="pem.json",
            content=f'{{\n  "service": "auth",\n  "private_key": "{pem_esc}",\n  "port": 443\n}}\n',
            strategy="placeholder",
            syntax_arg="json",
            str_paths=[("private_key",)],
        ),
        SyntaxCase(
            name="json_mask_strategy",
            kind="json",
            filename="mask.json",
            content=f'{{"aws": "{aws}", "openai": "{oai}"}}\n',
            strategy="mask",
            syntax_arg="json",
            str_paths=[("aws",), ("openai",)],
            expect_lossless_restore=False,
        ),
        SyntaxCase(
            name="json_partial_strategy",
            kind="json",
            filename="partial.json",
            content=f'{{"stripe": "{stripe}", "slack": "{slack}"}}\n',
            strategy="partial",
            syntax_arg="json",
            str_paths=[("stripe",), ("slack",)],
            expect_lossless_restore=False,
        ),
        SyntaxCase(
            name="json_array_secrets",
            kind="json",
            filename="arr.json",
            content=f'{{"tokens": ["{aws}", "{oai}", "{stripe}"]}}\n',
            strategy="placeholder",
            syntax_arg="json",
            str_paths=[("tokens", 0), ("tokens", 1), ("tokens", 2)],
        ),
        SyntaxCase(
            name="json_crlf_nested_unicode",
            kind="json",
            filename="crlf.json",
            content=f'{{\r\n  "标签": "🧪测试",\r\n  "auth": {{\r\n    "primary": "{oai}",\r\n    "backup": "{aws}"\r\n  }}\r\n}}\r\n',
            strategy="placeholder",
            syntax_arg="json",
            str_paths=[("标签",), ("auth", "primary"), ("auth", "backup")],
        ),
        SyntaxCase(
            name="json_prefixed_secret_inside_string",
            kind="json",
            filename="bearer.json",
            content=f'{{"header": "Bearer {oai} (prod)", "note": "escaped \\"quote\\""}}\n',
            strategy="placeholder",
            syntax_arg="json",
            str_paths=[("header",), ("note",)],
        ),
        SyntaxCase(
            name="json_auto_detect_by_content",
            kind="json",
            filename="payload.txt",
            content=f'{{"pem": "{pem_esc}", "key": "{oai}"}}\n',
            strategy="placeholder",
            syntax_arg="auto",
            str_paths=[("pem",), ("key",)],
        ),
        SyntaxCase(
            name="json_minified_single_line",
            kind="json",
            filename="mini.json",
            content=f'{{"a":"{oai}","b":"中文🚀","c":"{aws}","d":"{stripe}","tail":"ok"}}',
            strategy="placeholder",
            syntax_arg="json",
            str_paths=[("a",), ("b",), ("c",), ("d",), ("tail",)],
        ),
        SyntaxCase(
            name="json_pii_and_secret",
            kind="json",
            filename="pii.json",
            content=f'{{"owner": "{email}", "api_key": "{oai}"}}\n',
            strategy="placeholder",
            syntax_arg="json",
            str_paths=[("owner",), ("api_key",)],
            include_pii=True,
        ),
        SyntaxCase(
            name="json_escaped_backslash_and_unicode_adj",
            kind="json",
            filename="esc.json",
            content=f'{{"path": "C:\\\\keys\\\\{oai}", "u": "\\u0041{aws}\\u0042"}}\n',
            strategy="placeholder",
            syntax_arg="json",
            str_paths=[("path",), ("u",)],
        ),
        SyntaxCase(
            name="json_pem_with_prefix_and_suffix",
            kind="json",
            filename="pem_wrap.json",
            content=f'{{"blob": "prefix\\n{pem_esc}\\nsuffix"}}\n',
            strategy="placeholder",
            syntax_arg="json",
            str_paths=[("blob",)],
        ),
    ]


# ---------------------------------------------------------------------------
# Suite 2: Diagnostic Traceability Corpus (real external parser errors + AST)
# ---------------------------------------------------------------------------
@dataclass
class DiagCase:
    name: str
    kind: str  # "json_err" | "yaml_err" | "json_ast" | "yaml_ast"
    filename: str
    content: str
    syntax_arg: str
    strategy: str
    # For AST/schema diagnostics, locate this exact unique token in both view & orig
    target_token: str | None = None


def build_diag_cases() -> list[DiagCase]:
    aws = syn_aws()
    oai = syn_openai()
    stripe = syn_stripe()
    pem = syn_pem_lines()
    pem_esc = pem.replace("\n", "\\n")
    pem_indented_4 = "\n".join("    " + ln for ln in pem.splitlines())

    return [
        # --- Real Python json.JSONDecodeError & Node.js errors ---
        DiagCase(
            name="json_err_same_line_after_cjk_emoji_secret",
            kind="json_err",
            filename="err1.json",
            content=f'{{"msg":"你好🚀","key":"{oai}","bad": tru}}',
            syntax_arg="json",
            strategy="placeholder",
        ),
        DiagCase(
            name="json_err_trailing_comma_after_two_secrets",
            kind="json_err",
            filename="err2.json",
            content=f'{{"a":"{oai}","b":"{aws}","c":123,}}',
            syntax_arg="json",
            strategy="placeholder",
        ),
        DiagCase(
            name="json_err_after_escaped_pem",
            kind="json_err",
            filename="err3.json",
            content=f'{{\n  "k": "{pem_esc}",\n  "port": bad_value\n}}\n',
            syntax_arg="json",
            strategy="placeholder",
        ),
        DiagCase(
            name="json_err_crlf_multiline",
            kind="json_err",
            filename="err4.json",
            content=f'{{\r\n  "标题": "🔥生产",\r\n  "secret": "{oai}",\r\n  "broken": [1, 2, ]\r\n}}\r\n',
            syntax_arg="json",
            strategy="placeholder",
        ),
        DiagCase(
            name="json_err_same_line_mask_strategy",
            kind="json_err",
            filename="err5.json",
            content=f'{{"k":"{stripe}","x":@}}',
            syntax_arg="json",
            strategy="mask",
        ),
        # --- Real PyYAML yaml.YAMLError (ScannerError / ParserError) ---
        DiagCase(
            name="yaml_err_after_multiline_pem_collapse",
            kind="yaml_err",
            filename="err1.yaml",
            content=f"tls:\n  key: |\n{pem_indented_4}\n  ports: [80, 443\n",
            syntax_arg="yaml",
            strategy="placeholder",
        ),
        DiagCase(
            name="yaml_err_same_line_flow_after_secret",
            kind="yaml_err",
            filename="err2.yaml",
            content=f"cfg: {{ k: {oai}, list: [1, 2 }}\n",
            syntax_arg="yaml",
            strategy="placeholder",
        ),
        DiagCase(
            name="yaml_err_after_unquoted_secret_and_emoji",
            kind="yaml_err",
            filename="err3.yaml",
            content=f'name: "🚀服务"\napi_key: {oai}\nitems:\n  - ok\n  - [unclosed\n',
            syntax_arg="yaml",
            strategy="placeholder",
        ),
        DiagCase(
            name="yaml_err_crlf_after_two_secrets",
            kind="yaml_err",
            filename="err4.yaml",
            content=f"a: {oai}\r\nb: {aws}\r\nc: {{ x: [1, 2 }}\r\n",
            syntax_arg="yaml",
            strategy="placeholder",
        ),
        # --- Valid JSON/YAML AST Schema diagnostics (full span start..end) ---
        DiagCase(
            name="json_ast_schema_same_line_pdf_example",
            kind="json_ast",
            filename="pdf_example.json",
            content=f'{{"msg":"你好🚀","key":"{oai}","err":1}}',
            syntax_arg="json",
            strategy="placeholder",
            target_token='"err":1',
        ),
        DiagCase(
            name="json_ast_schema_after_escaped_pem",
            kind="json_ast",
            filename="pem_schema.json",
            content=f'{{"pem":"{pem_esc}","timeout":"NOT_AN_INT"}}',
            syntax_arg="json",
            strategy="placeholder",
            target_token='"NOT_AN_INT"',
        ),
        DiagCase(
            name="json_ast_schema_after_three_secrets_single_line",
            kind="json_ast",
            filename="multi_schema.json",
            content=f'{{"a":"{oai}","b":"{aws}","c":"{stripe}","port":"INVALID_PORT"}}',
            syntax_arg="json",
            strategy="placeholder",
            target_token='"INVALID_PORT"',
        ),
        DiagCase(
            name="yaml_ast_schema_after_pem_collapse",
            kind="yaml_ast",
            filename="pem_schema.yaml",
            content=f"tls:\n  key: |\n{pem_indented_4}\n  timeout: BAD_TIMEOUT\n",
            syntax_arg="yaml",
            strategy="placeholder",
            target_token="BAD_TIMEOUT",
        ),
        DiagCase(
            name="yaml_ast_schema_same_line_comment_after_secret",
            kind="yaml_ast",
            filename="comment_schema.yaml",
            content=f"api_key: {oai}  # ERR_CODE_42\n",
            syntax_arg="yaml",
            strategy="placeholder",
            target_token="ERR_CODE_42",
        ),
        DiagCase(
            name="yaml_ast_schema_flow_after_secret",
            kind="yaml_ast",
            filename="flow_schema.yaml",
            content=f'cfg: {{ label: "🧪", key: {oai}, retries: INVALID_RETRIES }}\n',
            syntax_arg="yaml",
            strategy="placeholder",
            target_token="INVALID_RETRIES",
        ),
        DiagCase(
            name="yaml_ast_schema_mask_strategy",
            kind="yaml_ast",
            filename="mask_schema.yaml",
            content=f"cfg: {{ key: {oai}, mode: BAD_MODE }}\n",
            syntax_arg="yaml",
            strategy="mask",
            target_token="BAD_MODE",
        ),
        DiagCase(
            name="yaml_ast_compound_plain_scalar_trailing_token",
            kind="yaml_ast",
            filename="compound_diag.yaml",
            content=f"note: {oai} BAD_ENV_TAG\n",
            syntax_arg="yaml",
            strategy="placeholder",
            target_token="BAD_ENV_TAG",
        ),
        DiagCase(
            name="yaml_ast_anchor_then_error",
            kind="yaml_ast",
            filename="anchor_diag.yaml",
            content=f"base: &k {oai}\nref: *k\ntimeout: BAD_ANCHOR_TIMEOUT\n",
            syntax_arg="yaml",
            strategy="placeholder",
            target_token="BAD_ANCHOR_TIMEOUT",
        ),
    ]


def run_syntax_suite(cli: Path, tmp: Path) -> tuple[int, int, int, int, int, list[str]]:
    cases = build_syntax_cases()
    total = len(cases)
    plain_ok_cnt = 0
    syntax_ok_cnt = 0
    restore_total = 0
    restore_ok_cnt = 0
    failures: list[str] = []

    for idx, c in enumerate(cases):
        orig_path = tmp / f"s{idx}_{c.filename}"
        orig_path.write_bytes(c.content.encode("utf-8"))

        # Sanity-check original parses cleanly
        checker = yaml_parse_check if c.kind == "yaml" else json_parse_check
        orig_ok, orig_msg = checker(c.content, c.str_paths)
        if not orig_ok:
            failures.append(f"[SYNTAX SANITY FAIL] {c.name}: original invalid: {orig_msg}")
            continue

        # 1) Plain mode baseline
        plain_out = tmp / f"s{idx}_plain.out"
        cmd_plain = [
            "redact",
            str(orig_path),
            "--syntax",
            "plain",
            "--strategy",
            c.strategy,
            "--output",
            str(plain_out),
        ]
        if c.include_pii:
            cmd_plain.append("--pii")
        p_plain = run_cli(cli, cmd_plain)
        if p_plain.returncode != 0:
            failures.append(
                f"[PLAIN CLI FAIL] {c.name}: {p_plain.stderr.decode('utf-8', errors='replace')}"
            )
            continue
        plain_text = plain_out.read_bytes().decode("utf-8")
        p_ok, _ = checker(plain_text, c.str_paths)
        if p_ok:
            plain_ok_cnt += 1

        # 2) Syntax-preserving mode
        syn_out = tmp / f"s{idx}_syn.out"
        map_out = tmp / f"s{idx}_syn.map.json"
        vault_out = tmp / f"s{idx}_syn.vault.json"
        cmd_syn = [
            "redact",
            str(orig_path),
            "--syntax",
            c.syntax_arg,
            "--strategy",
            c.strategy,
            "--map",
            str(map_out),
            "--vault",
            str(vault_out),
            "--output",
            str(syn_out),
        ]
        if c.include_pii:
            cmd_syn.append("--pii")
        p_syn = run_cli(cli, cmd_syn)
        if p_syn.returncode != 0:
            failures.append(
                f"[SYNTAX CLI FAIL] {c.name}: {p_syn.stderr.decode('utf-8', errors='replace')}"
            )
            continue
        syn_text = syn_out.read_bytes().decode("utf-8")
        s_ok, s_msg = checker(syn_text, c.str_paths)
        if s_ok:
            syntax_ok_cnt += 1
        else:
            failures.append(
                f"[SYNTAX PARSE FAIL] {c.name}: {s_msg}\n  redacted={syn_text!r}"
            )

        # Verify actual redaction occurred and zero raw secret leakage in view & map JSON
        map_raw = map_out.read_text(encoding="utf-8")
        map_obj = json.loads(map_raw)
        rep_cnt = sum(1 for s in map_obj.get("segments", []) if s.get("kind") == "replaced")
        if rep_cnt < 1 or syn_text == c.content:
            failures.append(f"[NO REDACTION] {c.name}: expected >=1 replaced segment, got {rep_cnt}")
        for sec in (syn_aws(), syn_openai(), syn_stripe(), syn_slack(), syn_email()):
            if sec in c.content:
                if sec in map_raw:
                    failures.append(f"[SECRET LEAK IN MAP] {c.name}: raw secret found in map JSON!")
                if sec in syn_text:
                    failures.append(f"[UNREDACTED SECRET] {c.name}: secret remained in redacted output!")

        # 3) Lossless restore with --map
        if c.expect_lossless_restore:
            restore_total += 1
            restored_out = tmp / f"s{idx}_restored.out"
            p_res = run_cli(
                cli,
                [
                    "restore",
                    str(syn_out),
                    "--vault",
                    str(vault_out),
                    "--map",
                    str(map_out),
                    "--output",
                    str(restored_out),
                ],
            )
            if p_res.returncode != 0:
                failures.append(
                    f"[RESTORE CLI FAIL] {c.name}: {p_res.stderr.decode('utf-8', errors='replace')}"
                )
            else:
                restored_text = restored_out.read_bytes().decode("utf-8")
                if restored_text == c.content:
                    restore_ok_cnt += 1
                else:
                    failures.append(
                        f"[RESTORE MISMATCH] {c.name}:\n  orig    ={c.content!r}\n  restored={restored_text!r}"
                    )

    return total, plain_ok_cnt, syntax_ok_cnt, restore_total, restore_ok_cnt, failures


def run_diag_suite(cli: Path, tmp: Path) -> tuple[int, int, int, int, list[str]]:
    cases = build_diag_cases()
    total_checks = 0  # utf16 + utf8 per case
    naive_exact = 0
    mapped_exact = 0
    silent_misalign = 0
    failures: list[str] = []

    for idx, c in enumerate(cases):
        orig_path = tmp / f"d{idx}_{c.filename}"
        view_path = tmp / f"d{idx}_view.out"
        map_path = tmp / f"d{idx}.map.json"
        orig_path.write_bytes(c.content.encode("utf-8"))

        p_red = run_cli(
            cli,
            [
                "redact",
                str(orig_path),
                "--syntax",
                c.syntax_arg,
                "--strategy",
                c.strategy,
                "--map",
                str(map_path),
                "--output",
                str(view_path),
            ],
        )
        if p_red.returncode != 0:
            failures.append(
                f"[DIAG REDACT FAIL] {c.name}: {p_red.stderr.decode('utf-8', errors='replace')}"
            )
            continue

        view_text = view_path.read_bytes().decode("utf-8")
        orig_text = c.content
        map_obj = json.loads(map_path.read_text(encoding="utf-8"))
        rep_cnt = sum(1 for s in map_obj.get("segments", []) if s.get("kind") == "replaced")
        if rep_cnt < 1 or view_text == orig_text:
            failures.append(f"[DIAG NO REDACTION] {c.name}: expected >=1 replaced segment, got {rep_cnt}")
            continue

        # Extract ground-truth character indices in BOTH orig and view from real external parser
        if c.kind == "json_err":
            try:
                json.loads(orig_text)
                failures.append(f"[DIAG SANITY] {c.name}: orig json unexpectedly valid")
                continue
            except json.JSONDecodeError as e_orig:
                orig_char_start = e_orig.pos
                orig_char_end = e_orig.pos
            try:
                json.loads(view_text)
                failures.append(f"[DIAG SANITY] {c.name}: view json unexpectedly valid")
                continue
            except json.JSONDecodeError as e_view:
                view_char_start = e_view.pos
                view_char_end = e_view.pos
            # Also assert Node.js rejects both
            if node_json_parse_ok(view_text)[0]:
                failures.append(f"[DIAG NODE SANITY] {c.name}: Node parsed invalid JSON")
                continue
        elif c.kind == "yaml_err":
            try:
                yaml.safe_load(orig_text)
                failures.append(f"[DIAG SANITY] {c.name}: orig yaml unexpectedly valid")
                continue
            except yaml.YAMLError as e_orig:
                mark_o = getattr(e_orig, "problem_mark", None)
                if mark_o is None:
                    failures.append(f"[DIAG SANITY] {c.name}: orig yaml error lacks problem_mark")
                    continue
                orig_char_start = mark_o.index
                orig_char_end = mark_o.index
            try:
                yaml.safe_load(view_text)
                failures.append(f"[DIAG SANITY] {c.name}: view yaml unexpectedly valid")
                continue
            except yaml.YAMLError as e_view:
                mark_v = getattr(e_view, "problem_mark", None)
                if mark_v is None:
                    failures.append(f"[DIAG SANITY] {c.name}: view yaml error lacks problem_mark")
                    continue
                view_char_start = mark_v.index
                view_char_end = mark_v.index
        else:
            # Valid JSON/YAML parsed by real external parser; verify schema token span
            if c.kind == "json_ast":
                json.loads(orig_text)
                json.loads(view_text)
                if not node_json_parse_ok(view_text)[0]:
                    failures.append(f"[DIAG NODE] {c.name}: Node failed to parse redacted JSON")
                    continue
            else:
                yaml.safe_load(orig_text)
                yaml.safe_load(view_text)
            assert c.target_token is not None
            o_idx = orig_text.find(c.target_token)
            v_idx = view_text.find(c.target_token)
            if o_idx < 0 or v_idx < 0:
                failures.append(f"[DIAG TOKEN] {c.name}: target token not found")
                continue
            orig_char_start = o_idx
            orig_char_end = o_idx + len(c.target_token)
            view_char_start = v_idx
            view_char_end = v_idx + len(c.target_token)

        for enc in ("utf16", "utf8"):
            total_checks += 1
            v_sl, v_sc = line_col_of_char_idx(view_text, view_char_start, enc)
            v_el, v_ec = line_col_of_char_idx(view_text, view_char_end, enc)
            o_sl, o_sc = line_col_of_char_idx(orig_text, orig_char_start, enc)
            o_el, o_ec = line_col_of_char_idx(orig_text, orig_char_end, enc)

            o_s_off = (
                char_idx_to_utf16_off(orig_text, orig_char_start)
                if enc == "utf16"
                else char_idx_to_utf8_off(orig_text, orig_char_start)
            )
            o_e_off = (
                char_idx_to_utf16_off(orig_text, orig_char_end)
                if enc == "utf16"
                else char_idx_to_utf8_off(orig_text, orig_char_end)
            )
            v_s_off = (
                char_idx_to_utf16_off(view_text, view_char_start)
                if enc == "utf16"
                else char_idx_to_utf8_off(view_text, view_char_start)
            )
            v_e_off = (
                char_idx_to_utf16_off(view_text, view_char_end)
                if enc == "utf16"
                else char_idx_to_utf8_off(view_text, view_char_end)
            )

            # Naive baseline: reuse redacted line/col directly on original document
            if (v_sl, v_sc, v_el, v_ec) == (o_sl, o_sc, o_el, o_ec):
                naive_exact += 1

            # MoonLeak locate (view -> orig)
            p_loc = run_cli(
                cli,
                [
                    "locate",
                    "--map",
                    str(map_path),
                    "--view",
                    str(view_path),
                    "--line",
                    str(v_sl),
                    "--col",
                    str(v_sc),
                    "--end-line",
                    str(v_el),
                    "--end-col",
                    str(v_ec),
                    "--encoding",
                    enc,
                    "--format",
                    "json",
                ],
            )
            if p_loc.returncode != 0:
                failures.append(
                    f"[LOCATE FAIL] {c.name} ({enc}): rc={p_loc.returncode} out={p_loc.stdout.decode()} err={p_loc.stderr.decode()}"
                )
                continue
            res = json.loads(p_loc.stdout.decode("utf-8"))
            if res.get("status") != "exact":
                failures.append(f"[LOCATE STATUS] {c.name} ({enc}): {res}")
                continue
            sp = res["span"]
            got_tuple = (
                sp["start_offset"],
                sp["end_offset"],
                sp["start_line"],
                sp["start_column"],
                sp["end_line"],
                sp["end_column"],
            )
            exp_tuple = (o_s_off, o_e_off, o_sl, o_sc, o_el, o_ec)
            if got_tuple != exp_tuple:
                silent_misalign += 1
                failures.append(
                    f"[SILENT MISALIGN] {c.name} ({enc}): got={got_tuple} exp={exp_tuple}"
                )
                continue

            # Check exact slice text equivalence if non-empty span
            if o_s_off < o_e_off:
                slicer = slice_by_utf16 if enc == "utf16" else slice_by_utf8
                if slicer(orig_text, sp["start_offset"], sp["end_offset"]) != slicer(
                    view_text, v_s_off, v_e_off
                ):
                    silent_misalign += 1
                    failures.append(f"[SLICE MISMATCH] {c.name} ({enc})")
                    continue

            # Check reverse round-trip (orig -> view)
            p_rev = run_cli(
                cli,
                [
                    "locate",
                    "--map",
                    str(map_path),
                    "--orig",
                    str(orig_path),
                    "--reverse",
                    "--offset",
                    str(o_s_off),
                    "--end-offset",
                    str(o_e_off),
                    "--encoding",
                    enc,
                    "--format",
                    "json",
                ],
            )
            if p_rev.returncode != 0:
                failures.append(f"[REVERSE FAIL] {c.name} ({enc}): {p_rev.stdout.decode()}")
                continue
            rev_sp = json.loads(p_rev.stdout.decode("utf-8"))["span"]
            if (rev_sp["start_offset"], rev_sp["end_offset"]) != (v_s_off, v_e_off):
                silent_misalign += 1
                failures.append(
                    f"[REVERSE MISALIGN] {c.name} ({enc}): got={(rev_sp['start_offset'], rev_sp['end_offset'])} exp={(v_s_off, v_e_off)}"
                )
                continue

            mapped_exact += 1

    return total_checks, naive_exact, mapped_exact, silent_misalign, failures


# ---------------------------------------------------------------------------
# Suite 3: Strict Boundary Rejection & Zero-Silent-Misalignment Adversarial Tests
# ---------------------------------------------------------------------------
def run_rejection_suite(cli: Path, tmp: Path) -> tuple[int, int, list[str]]:
    oai = syn_openai()
    doc = f'{{"msg":"你好🚀","key":"{oai}","err":1}}'
    orig_path = tmp / "rej_orig.json"
    view_path = tmp / "rej_view.json"
    stale_path = tmp / "rej_stale.json"
    map_path = tmp / "rej.map.json"
    orig_path.write_bytes(doc.encode("utf-8"))

    p = run_cli(
        cli,
        [
            "redact",
            str(orig_path),
            "--syntax",
            "json",
            "--map",
            str(map_path),
            "--output",
            str(view_path),
        ],
    )
    assert p.returncode == 0, p.stderr.decode()
    view_text = view_path.read_bytes().decode("utf-8")
    stale_path.write_bytes((view_text + " ").encode("utf-8"))

    ph = "{{MOONLEAK_OPENAI_API_KEY_1}}"
    ph_char = view_text.find(ph)
    assert ph_char >= 0, f"placeholder not found in {view_text}"
    ph_u16_s = char_idx_to_utf16_off(view_text, ph_char)
    ph_u16_e = char_idx_to_utf16_off(view_text, ph_char + len(ph))
    rocket_char = view_text.find("🚀")
    rocket_u16 = char_idx_to_utf16_off(view_text, rocket_char)
    cjk_char = view_text.find("你")
    cjk_u8 = char_idx_to_utf8_off(view_text, cjk_char)

    tests: list[tuple[str, list[str], str]] = [
        (
            "point_inside_redacted",
            [
                "--view",
                str(view_path),
                "--offset",
                str(ph_u16_s + 5),
                "--encoding",
                "utf16",
            ],
            "inside_redacted",
        ),
        (
            "span_inside_redacted",
            [
                "--view",
                str(view_path),
                "--offset",
                str(ph_u16_s + 2),
                "--end-offset",
                str(ph_u16_e - 2),
                "--encoding",
                "utf16",
            ],
            "inside_redacted",
        ),
        (
            "span_covering_full_placeholder_plus_context",
            [
                "--view",
                str(view_path),
                "--offset",
                str(ph_u16_s - 3),
                "--end-offset",
                str(ph_u16_e + 3),
                "--encoding",
                "utf16",
            ],
            "spans_redacted",
        ),
        (
            "span_crossing_left_boundary",
            [
                "--view",
                str(view_path),
                "--offset",
                str(ph_u16_s - 2),
                "--end-offset",
                str(ph_u16_s + 4),
                "--encoding",
                "utf16",
            ],
            "spans_redacted",
        ),
        (
            "span_crossing_right_boundary",
            [
                "--view",
                str(view_path),
                "--offset",
                str(ph_u16_e - 4),
                "--end-offset",
                str(ph_u16_e + 2),
                "--encoding",
                "utf16",
            ],
            "spans_redacted",
        ),
        (
            "utf16_surrogate_pair_split",
            [
                "--view",
                str(view_path),
                "--offset",
                str(rocket_u16 + 1),
                "--encoding",
                "utf16",
            ],
            "invalid_boundary",
        ),
        (
            "utf8_multibyte_cjk_split",
            [
                "--view",
                str(view_path),
                "--offset",
                str(cjk_u8 + 1),
                "--encoding",
                "utf8",
            ],
            "invalid_boundary",
        ),
        (
            "reversed_span_start_gt_end",
            [
                "--view",
                str(view_path),
                "--offset",
                "10",
                "--end-offset",
                "5",
                "--encoding",
                "utf16",
            ],
            "invalid_boundary",
        ),
        (
            "line_out_of_bounds",
            [
                "--view",
                str(view_path),
                "--line",
                "99",
                "--col",
                "1",
                "--encoding",
                "utf16",
            ],
            "out_of_bounds",
        ),
        (
            "stale_snapshot_digest_mismatch",
            [
                "--view",
                str(stale_path),
                "--offset",
                "0",
                "--encoding",
                "utf16",
            ],
            "version_mismatch",
        ),
        # R4: Missing snapshot on non-ASCII interior offset MUST NOT falsely report exact
        (
            "no_snapshot_utf16_surrogate_split",
            [
                "--offset",
                str(rocket_u16 + 1),
                "--encoding",
                "utf16",
            ],
            "invalid_boundary",
        ),
        (
            "no_snapshot_utf8_multibyte_split",
            [
                "--offset",
                str(cjk_u8 + 1),
                "--encoding",
                "utf8",
            ],
            "invalid_boundary",
        ),
    ]

    # R5: CRLF split rejection (with and without snapshot)
    crlf_orig = tmp / "crlf_rej_orig.txt"
    crlf_view = tmp / "crlf_rej_view.txt"
    crlf_map = tmp / "crlf_rej.map.json"
    crlf_orig.write_bytes(f"ab\r\nkey={oai}\r\ncd\r\n".encode("utf-8"))
    p_c = run_cli(
        cli,
        ["redact", str(crlf_orig), "--map", str(crlf_map), "--output", str(crlf_view)],
    )
    assert p_c.returncode == 0, p_c.stderr.decode()

    passed = 0
    failures: list[str] = []
    for name, extra_args, expected_status in tests:
        res_proc = run_cli(
            cli,
            ["locate", "--map", str(map_path), "--format", "json", *extra_args],
        )
        if res_proc.returncode != 1:
            failures.append(
                f"[REJ EXIT CODE] {name}: expected exit 1, got {res_proc.returncode} (out={res_proc.stdout.decode()})"
            )
            continue
        payload = json.loads(res_proc.stdout.decode("utf-8"))
        if payload.get("status") != expected_status:
            failures.append(
                f"[REJ STATUS] {name}: expected {expected_status}, got {payload.get('status')} ({payload})"
            )
            continue
        passed += 1

    crlf_tests = [
        (
            "crlf_split_with_snapshot",
            ["--view", str(crlf_view), "--offset", "0", "--end-offset", "3", "--encoding", "utf16"],
        ),
        (
            "crlf_split_without_snapshot",
            ["--offset", "0", "--end-offset", "3", "--encoding", "utf16"],
        ),
    ]
    for name, extra_args in crlf_tests:
        res_proc = run_cli(
            cli,
            ["locate", "--map", str(crlf_map), "--format", "json", *extra_args],
        )
        if res_proc.returncode != 1:
            failures.append(
                f"[REJ EXIT CODE] {name}: expected exit 1, got {res_proc.returncode} (out={res_proc.stdout.decode()})"
            )
            continue
        payload = json.loads(res_proc.stdout.decode("utf-8"))
        if payload.get("status") != "invalid_boundary":
            failures.append(
                f"[REJ STATUS] {name}: expected invalid_boundary, got {payload.get('status')} ({payload})"
            )
            continue
        passed += 1

    return len(tests) + len(crlf_tests), passed, failures


# ---------------------------------------------------------------------------
# Suite 4 (R1): Wrong-Vault Rejection & `--delete-vault` Protection Suite
# ---------------------------------------------------------------------------
def run_vault_safety_suite(cli: Path, tmp: Path) -> tuple[int, int, list[str]]:
    oai_a = syn_openai()
    oai_b = "sk-" + "proj-1Ab2Cd3Ef4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Y"
    aws_c = syn_aws()

    a_orig = tmp / "v_a.yaml"
    a_view = tmp / "v_a.redacted.yaml"
    a_map = tmp / "v_a.map.json"
    a_vault = tmp / "v_a.vault.json"
    a_orig.write_bytes(f"api_key: {oai_a}\nenv: a\n".encode("utf-8"))

    b_orig = tmp / "v_b.yaml"
    b_view = tmp / "v_b.redacted.yaml"
    b_map = tmp / "v_b.map.json"
    b_vault = tmp / "v_b.vault.json"
    b_orig.write_bytes(f"api_key: {oai_b}\nenv: b\n".encode("utf-8"))

    c_orig = tmp / "v_c.yaml"
    c_view = tmp / "v_c.redacted.yaml"
    c_vault = tmp / "v_c.vault.json"
    c_orig.write_bytes(f"aws_key: {aws_c}\nenv: c\n".encode("utf-8"))

    empty_vault = tmp / "v_empty.vault.json"
    empty_vault.write_text('{"version":"1","entries":[]}', encoding="utf-8")

    for src, view, mp, vt in (
        (a_orig, a_view, a_map, a_vault),
        (b_orig, b_view, b_map, b_vault),
    ):
        p = run_cli(
            cli,
            ["redact", str(src), "--syntax", "yaml", "--map", str(mp), "--vault", str(vt), "--output", str(view)],
        )
        assert p.returncode == 0, p.stderr.decode()
    p = run_cli(cli, ["redact", str(c_orig), "--syntax", "yaml", "--vault", str(c_vault), "--output", str(c_view)])
    assert p.returncode == 0, p.stderr.decode()

    passed = 0
    total = 8
    failures: list[str] = []

    # 1. Wrong vault with non-matching rule (C has AWS, A has OpenAI) + --delete-vault
    out1 = tmp / "v_out1.yaml"
    p1 = run_cli(cli, ["restore", str(a_view), "--vault", str(c_vault), "--delete-vault", "--output", str(out1)])
    if p1.returncode == 1 and c_vault.exists() and not out1.exists():
        passed += 1
    else:
        failures.append(f"[VAULT R1-1] expected exit 1 & vault preserved: rc={p1.returncode} exists={c_vault.exists()} out={out1.exists()}")

    # 2. Wrong vault with COLLIDING placeholder name (`OPENAI_API_KEY_1`) WITH --map + --delete-vault
    out2 = tmp / "v_out2.yaml"
    p2 = run_cli(
        cli,
        ["restore", str(a_view), "--map", str(a_map), "--vault", str(b_vault), "--delete-vault", "--output", str(out2)],
    )
    if p2.returncode == 1 and b_vault.exists() and not out2.exists():
        passed += 1
    else:
        failures.append(f"[VAULT R1-2] colliding vault with --map must be rejected: rc={p2.returncode} exists={b_vault.exists()} out={out2.exists()}")

    # 3. R1.1: TWO BYTE-IDENTICAL redacted JSON files (`alice` vs `bobby` -> same view_digest!)
    #    Restoring A's redacted file with B's vault WITHOUT --map + --delete-vault MUST fail & preserve Vault B!
    id_a = tmp / "r11_a.json"
    id_a_view = tmp / "r11_a.redacted.json"
    id_a_vault = tmp / "r11_a.vault.json"
    id_b = tmp / "r11_b.json"
    id_b_view = tmp / "r11_b.redacted.json"
    id_b_vault = tmp / "r11_b.vault.json"
    id_a.write_bytes(b'{"owner":"alice@moonlab.test","timeout":30}\n')
    id_b.write_bytes(b'{"owner":"bobby@moonlab.test","timeout":30}\n')
    assert run_cli(cli, ["redact", str(id_a), "--pii", "--syntax", "json", "--vault", str(id_a_vault), "--output", str(id_a_view)]).returncode == 0
    assert run_cli(cli, ["redact", str(id_b), "--pii", "--syntax", "json", "--vault", str(id_b_vault), "--output", str(id_b_view)]).returncode == 0
    assert id_a_view.read_bytes() == id_b_view.read_bytes(), "R1.1 sanity: redacted outputs must be byte-identical"
    out3 = tmp / "v_out3.json"
    p3 = run_cli(cli, ["restore", str(id_a_view), "--vault", str(id_b_vault), "--delete-vault", "--output", str(out3)])
    if p3.returncode == 1 and id_b_vault.exists() and not out3.exists():
        passed += 1
    else:
        failures.append(f"[VAULT R1.1] byte-identical redacted doc without --map must refuse --delete-vault: rc={p3.returncode} exists={id_b_vault.exists()} out={out3.exists()}")

    # 4. Empty vault on redacted doc + --delete-vault
    out4 = tmp / "v_out4.yaml"
    p4 = run_cli(cli, ["restore", str(a_view), "--vault", str(empty_vault), "--delete-vault", "--output", str(out4)])
    if p4.returncode == 1 and empty_vault.exists() and not out4.exists():
        passed += 1
    else:
        failures.append(f"[VAULT R1-4] empty vault must be rejected & preserved: rc={p4.returncode} exists={empty_vault.exists()}")

    # 5. Correct vault + --map + --delete-vault succeeds, restores exact bytes, and deletes vault
    out5 = tmp / "v_out5.yaml"
    p5 = run_cli(
        cli,
        ["restore", str(a_view), "--map", str(a_map), "--vault", str(a_vault), "--delete-vault", "--output", str(out5)],
    )
    if p5.returncode == 0 and (not a_vault.exists()) and out5.exists() and out5.read_bytes() == a_orig.read_bytes():
        passed += 1
    else:
        failures.append(f"[VAULT R1-5] valid restore --delete-vault failed: rc={p5.returncode} exists={a_vault.exists()} err={p5.stderr.decode()}")

    # 6. R1.2: AI-edited file (one of two emails deleted) + correct --map + --vault + --delete-vault
    #    MUST write restored remaining email (exit 0) AND MUST PRESERVE Vault file on disk!
    ed_orig = tmp / "r12_orig.json"
    ed_view = tmp / "r12_view.json"
    ed_map = tmp / "r12.map.json"
    ed_vault = tmp / "r12.vault.json"
    ed_orig.write_bytes(b'{"primary":"alice@moonlab.test","backup":"bob@moonlab.test"}\n')
    assert run_cli(cli, ["redact", str(ed_orig), "--pii", "--syntax", "json", "--map", str(ed_map), "--vault", str(ed_vault), "--output", str(ed_view)]).returncode == 0
    ed_modified = tmp / "r12_ai_edited.json"
    ed_modified.write_bytes(b'{"primary":"{{MOONLEAK_PII_EMAIL_1}}"}\n')
    out6 = tmp / "v_out6.json"
    p6 = run_cli(cli, ["restore", str(ed_modified), "--map", str(ed_map), "--vault", str(ed_vault), "--delete-vault", "--output", str(out6)])
    if p6.returncode == 0 and out6.exists() and b"alice@moonlab.test" in out6.read_bytes() and ed_vault.exists():
        passed += 1
    else:
        failures.append(f"[VAULT R1.2] AI-edited restore must output AND preserve vault: rc={p6.returncode} out={out6.exists()} vault_exists={ed_vault.exists()} err={p6.stderr.decode()}")

    # 7. R7 (with --map): Config legitimately containing `MOONLEAK_VAULT_KEY` restores losslessly
    r7_orig = tmp / "r7_orig.json"
    r7_view = tmp / "r7_view.json"
    r7_map = tmp / "r7.map.json"
    r7_vault = tmp / "r7.vault.json"
    r7_orig.write_bytes(b'{"owner":"alice@moonlab.test","keyEnv":"MOONLEAK_VAULT_KEY"}\n')
    assert run_cli(cli, ["redact", str(r7_orig), "--pii", "--syntax", "json", "--map", str(r7_map), "--vault", str(r7_vault), "--output", str(r7_view)]).returncode == 0
    out7 = tmp / "v_out7.json"
    p7 = run_cli(cli, ["restore", str(r7_view), "--map", str(r7_map), "--vault", str(r7_vault), "--output", str(out7)])
    if p7.returncode == 0 and out7.exists() and out7.read_bytes() == r7_orig.read_bytes():
        passed += 1
    else:
        failures.append(f"[VAULT R7-map] legitimate MOONLEAK_VAULT_KEY rejected: rc={p7.returncode} err={p7.stderr.decode()}")

    # 8. R7 (without --map, best-effort): `MOONLEAK_VAULT_KEY` still restores cleanly without false positive
    out8 = tmp / "v_out8.json"
    p8 = run_cli(cli, ["restore", str(r7_view), "--vault", str(r7_vault), "--output", str(out8)])
    if p8.returncode == 0 and out8.exists() and out8.read_bytes() == r7_orig.read_bytes():
        passed += 1
    else:
        failures.append(f"[VAULT R7-nomap] legitimate MOONLEAK_VAULT_KEY rejected without --map: rc={p8.returncode} err={p8.stderr.decode()}")

    return total, passed, failures


def main() -> int:
    cli = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_CLI
    if not cli.exists():
        print(f"ERROR: CLI binary not found at {cli}", file=sys.stderr)
        print("Build it first with: moon build --target native --release cmd/cli", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="moonleak_eval_") as td:
        tmp = Path(td)
        s_total, s_plain, s_syn, r_total, r_ok, s_fail = run_syntax_suite(cli, tmp)
        d_total, d_naive, d_mapped, d_silent, d_fail = run_diag_suite(cli, tmp)
        j_total, j_ok, j_fail = run_rejection_suite(cli, tmp)
        v_total, v_ok, v_fail = run_vault_safety_suite(cli, tmp)

    all_failures = [*s_fail, *d_fail, *j_fail, *v_fail]

    print("=" * 72)
    print("MoonLeak External-Parser Verification Report")
    print("Oracles: Python json + PyYAML", yaml.__version__, "+ Node.js JSON.parse")
    print("=" * 72)
    print(f"1. Syntax-Preserving Redaction ({s_total} YAML/JSON cases):")
    print(f"   - Plain redaction valid & type-safe : {s_plain}/{s_total} ({s_plain / s_total * 100:.1f}%)")
    print(f"   - MoonLeak --syntax valid & type-safe: {s_syn}/{s_total} ({s_syn / s_total * 100:.1f}%)")
    print(f"   - Lossless `restore --map` fidelity : {r_ok}/{r_total} ({r_ok / r_total * 100:.1f}%)")
    print(f"2. Diagnostic Coordinate Traceability ({d_total} UTF-16 & UTF-8 queries across {d_total // 2} docs):")
    print(f"   - Naive coordinate reuse exact      : {d_naive}/{d_total} ({d_naive / d_total * 100:.1f}%)")
    print(f"   - MoonLeak `locate` exact + roundtrip: {d_mapped}/{d_total} ({d_mapped / d_total * 100:.1f}%)")
    print(f"   - Silent misalignments              : {d_silent}")
    print(f"3. Strict Boundary Rejection ({j_total} adversarial queries):")
    print(f"   - Correctly rejected (exit 1)       : {j_ok}/{j_total} ({j_ok / j_total * 100:.1f}%)")
    print(f"4. Wrong-Vault & `--delete-vault` Safety ({v_total} adversarial checks):")
    print(f"   - Passed (wrong vaults preserved)   : {v_ok}/{v_total} ({v_ok / v_total * 100:.1f}%)")
    print("=" * 72)

    if all_failures:
        print(f"\nFAILURES ({len(all_failures)}):")
        for f in all_failures:
            print("  -", f)
        return 1
    print("\nALL EXTERNAL PARSER VERIFICATIONS PASSED (0 silent misalignments).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
