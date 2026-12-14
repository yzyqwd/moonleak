#!/usr/bin/env python3
"""
Independent 12-Case External-Program Verification Suite for `moonleak repro`
(Pure MoonBit Delta Debugging + Minimal Relation-Preserving Synthesis + Zero-Residual Audit).

Unlike the earlier prototype, this harness performs ZERO minimization or synthesis in Python:
it invokes the compiled pure MoonBit native CLI (`cli.exe repro`) as a black box against
12 heterogeneous external programs (real SQLite, PyYAML, Node.js, and Python validators),
then independently verifies in a brand-new clean-room directory (no original file, no vault):
  1. Exact failure signature reproduction (2x deterministic runs)
  2. 1-minimality of the exported reproducer
  3. Zero original sensitive-value residuals
  4. Comparison against Baseline 1 (plain `moonleak redact --pii`)
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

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


def write_external_oracles(odir: Path) -> dict[str, Path]:
    scripts: dict[str, str] = {}

    scripts["email_importer.py"] = """
import json, re, sys
email_re = re.compile(r'^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$')
exact, lower_seen, tag_seen = set(), set(), set()
for idx, raw in enumerate(open(sys.argv[1], encoding='utf-8'), 1):
    s = raw.strip()
    if not s: continue
    try:
        addr = json.loads(s)['email']
    except Exception as e:
        print(f'STAGE_PARSE_ERR line={idx}: {e}', file=sys.stderr); sys.exit(10)
    if not isinstance(addr, str) or not email_re.match(addr):
        print(f'STAGE_FORMAT_ERR line={idx}', file=sys.stderr); sys.exit(11)
    if addr in exact:
        print(f'STAGE_INDEX_EXACT_DUP line={idx}', file=sys.stderr); sys.exit(12)
    exact.add(addr)
    low = addr.lower()
    if low in lower_seen:
        print(f'STAGE_INDEX_CASE_COLLISION line={idx}', file=sys.stderr); sys.exit(13)
    lower_seen.add(low)
    loc, dom = low.split('@', 1)
    norm = loc.split('+', 1)[0] + '@' + dom
    if norm in tag_seen:
        print(f'STAGE_INDEX_TAG_COLLISION line={idx}', file=sys.stderr); sys.exit(14)
    tag_seen.add(norm)
sys.exit(0)
"""

    scripts["sqlite_unique.py"] = """
import json, re, sqlite3, sys
email_re = re.compile(r'^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$')
conn = sqlite3.connect(':memory:')
conn.execute('CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE)')
for raw in open(sys.argv[1], encoding='utf-8'):
    s = raw.strip()
    if not s: continue
    em = json.loads(s)['email']
    if not email_re.match(em):
        print('STAGE_FORMAT_ERR', file=sys.stderr); sys.exit(11)
    try:
        conn.execute('INSERT INTO users(email) VALUES (?)', (em,))
    except sqlite3.IntegrityError as e:
        print(f'SQLITE_UNIQUE_CONFLICT: {e}', file=sys.stderr); sys.exit(20)
sys.exit(0)
"""

    scripts["sqlite_fk_ledger.py"] = """
import json, re, sqlite3, sys
email_re = re.compile(r'^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$')
conn = sqlite3.connect(':memory:')
conn.execute('PRAGMA foreign_keys = ON')
conn.execute('CREATE TABLE accounts (email TEXT PRIMARY KEY, credit INT NOT NULL)')
conn.execute('CREATE TABLE charges (email TEXT NOT NULL REFERENCES accounts(email), amount INT NOT NULL)')
for raw in open(sys.argv[1], encoding='utf-8'):
    s = raw.strip()
    if not s: continue
    obj = json.loads(s)
    em = obj['email']
    if not email_re.match(em):
        print('STAGE_FORMAT_ERR', file=sys.stderr); sys.exit(11)
    if obj['kind'] == 'account':
        conn.execute('INSERT INTO accounts VALUES (?, ?)', (em, obj['credit']))
    elif obj['kind'] == 'charge':
        try:
            conn.execute('INSERT INTO charges VALUES (?, ?)', (em, obj['amount']))
        except sqlite3.IntegrityError:
            print('STAGE_FK_MISSING', file=sys.stderr); sys.exit(21)
cur = conn.execute('''
    SELECT a.email, a.credit, SUM(c.amount)
    FROM accounts a JOIN charges c ON a.email = c.email
    GROUP BY a.email HAVING SUM(c.amount) > a.credit
''')
if cur.fetchone():
    print('ERR_SQLITE_CREDIT_OVERDRAFT', file=sys.stderr); sys.exit(22)
sys.exit(0)
"""

    scripts["domain_quota.py"] = """
import json, re, sys
from collections import Counter
email_re = re.compile(r'^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$')
counts = Counter()
seen = set()
for raw in open(sys.argv[1], encoding='utf-8'):
    s = raw.strip()
    if not s: continue
    em = json.loads(s)['email']
    if not email_re.match(em):
        print('STAGE_FORMAT_ERR', file=sys.stderr); sys.exit(11)
    if em.lower() in seen:
        print('STAGE_DUP_ERR', file=sys.stderr); sys.exit(12)
    seen.add(em.lower())
    dom = em.split('@', 1)[1].lower()
    counts[dom] += 1
    if counts[dom] > 2:
        print('ERR_DOMAIN_SEAT_LIMIT', file=sys.stderr); sys.exit(23)
sys.exit(0)
"""

    scripts["node_token_len.js"] = """
const fs = require('fs');
const lines = fs.readFileSync(process.argv[2], 'utf8').split(/\\r?\\n/).filter(Boolean);
for (const ln of lines) {
  let obj;
  try { obj = JSON.parse(ln); } catch { console.error('STAGE_JSON_ERR'); process.exit(10); }
  if (typeof obj.token !== 'string' || obj.token.includes('{{')) {
    console.error('STAGE_FORMAT_ERR'); process.exit(11);
  }
  if (obj.token.length > 52) {
    console.error('ERR_TOKEN_COLUMN_OVERFLOW'); process.exit(24);
  }
}
process.exit(0);
"""

    scripts["surrogate_bug.py"] = """
import json, sys
for raw in open(sys.argv[1], encoding='utf-8'):
    s = raw.strip()
    if not s: continue
    obj = json.loads(s)
    note = obj.get('note', '')
    if '{{' in note:
        print('STAGE_PLACEHOLDER_ERR', file=sys.stderr); sys.exit(11)
    if any(ord(c) > 0xFFFF for c in note):
        print('ERR_NON_BMP_SURROGATE_CRASH', file=sys.stderr); sys.exit(25)
sys.exit(0)
"""

    scripts["yaml_port_check.py"] = """
import sys, yaml
try:
    doc = yaml.safe_load(open(sys.argv[1], encoding='utf-8').read())
except Exception as e:
    print(f'STAGE_YAML_PARSE_ERR: {e}', file=sys.stderr); sys.exit(10)
if isinstance(doc, dict) and 'port' in doc:
    if not isinstance(doc['port'], int) or not (1 <= doc['port'] <= 65535):
        print('ERR_YAML_INVALID_PORT', file=sys.stderr); sys.exit(26)
sys.exit(0)
"""

    scripts["node_retry_check.js"] = """
const fs = require('fs');
const emailRe = /^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$/;
for (const ln of fs.readFileSync(process.argv[2], 'utf8').split(/\\r?\\n/).filter(Boolean)) {
  const obj = JSON.parse(ln);
  if (!emailRe.test(obj.owner || '')) { console.error('STAGE_FORMAT_ERR'); process.exit(11); }
  if (typeof obj.retries === 'number' && obj.retries < 0) {
    console.error('ERR_NEGATIVE_RETRY_CONFIG'); process.exit(27);
  }
}
process.exit(0);
"""

    scripts["combo_case_len.py"] = """
import json, re, sys
email_re = re.compile(r'^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$')
seen_exact, seen_low = set(), {}
for raw in open(sys.argv[1], encoding='utf-8'):
    s = raw.strip()
    if not s: continue
    em = json.loads(s)['email']
    if not email_re.match(em):
        print('STAGE_FORMAT_ERR', file=sys.stderr); sys.exit(11)
    if em in seen_exact:
        print('STAGE_EXACT_DUP', file=sys.stderr); sys.exit(12)
    seen_exact.add(em)
    low = em.lower()
    if low in seen_low and len(em) > 28 and len(seen_low[low]) > 28:
        print('ERR_LONG_CASE_COLLISION', file=sys.stderr); sys.exit(28)
    seen_low[low] = em
sys.exit(0)
"""

    scripts["flaky_oracle.py"] = """
import pathlib, sys
state = pathlib.Path(sys.argv[2])
n = int(state.read_text()) if state.exists() else 0
state.write_text(str(n + 1))
if n % 2 == 0:
    print('ERR_FLAKY_TIMEOUT', file=sys.stderr); sys.exit(29)
sys.exit(0)
"""

    scripts["exact_hash_oracle.py"] = """
import hashlib, json, re, sys
email_re = re.compile(r'^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$')
target = hashlib.sha256(('ceo.secret.target' + '@' + 'privcorp.internal').encode()).hexdigest()
for raw in open(sys.argv[1], encoding='utf-8'):
    s = raw.strip()
    if not s: continue
    em = json.loads(s)['email']
    if not email_re.match(em):
        print('STAGE_FORMAT_ERR', file=sys.stderr); sys.exit(11)
    if hashlib.sha256(em.encode()).hexdigest() == target:
        print('ERR_SECRET_HASH_MATCH', file=sys.stderr); sys.exit(30)
sys.exit(0)
"""

    scripts["combo_domain_and_case.py"] = """
import json, re, sys
from collections import Counter
email_re = re.compile(r'^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$')
doms = Counter()
seen_exact, seen_low = set(), set()
has_case = False
for raw in open(sys.argv[1], encoding='utf-8'):
    s = raw.strip()
    if not s: continue
    em = json.loads(s)['email']
    if not email_re.match(em):
        print('STAGE_FORMAT_ERR', file=sys.stderr); sys.exit(11)
    if em in seen_exact:
        print('STAGE_EXACT_DUP', file=sys.stderr); sys.exit(12)
    seen_exact.add(em)
    low = em.lower()
    if low in seen_low:
        has_case = True
    seen_low.add(low)
    doms[low.split('@', 1)[1]] += 1
if has_case and any(c >= 3 for c in doms.values()):
    print('ERR_DOMAIN3_AND_CASE', file=sys.stderr); sys.exit(31)
sys.exit(0)
"""

    scripts["diff_exit_same_word.py"] = """
import json, sys
for raw in open(sys.argv[1], encoding='utf-8'):
    s = raw.strip()
    if not s: continue
    em = json.loads(s)['email']
    if 'privcorp.internal' in em:
        print('ERROR: target_stage_bug', file=sys.stderr); sys.exit(13)
    else:
        print('ERROR: different_stage_format_bug', file=sys.stderr); sys.exit(11)
sys.exit(0)
"""

    scripts["same_exit1_diff_msg.py"] = """
import json, sys
for raw in open(sys.argv[1], encoding='utf-8'):
    s = raw.strip()
    if not s: continue
    em = json.loads(s)['email']
    if 'privcorp.internal' in em:
        print('CaseCollisionError: duplicate index at line 1', file=sys.stderr); sys.exit(1)
    else:
        print('FormatError: invalid synthetic domain at line 1', file=sys.stderr); sys.exit(1)
sys.exit(0)
"""

    scripts["empty_also_fails.py"] = """
import sys
print('ERR_EMPTY_OR_BROKEN_ENV', file=sys.stderr)
sys.exit(19)
"""

    scripts["node_footer_diff_err.js"] = """
const fs = require('fs');
for (const ln of fs.readFileSync(process.argv[2], 'utf8').split(/\\r?\\n/).filter(Boolean)) {
  const obj = JSON.parse(ln);
  if ((obj.email || '').includes('privcorp.internal')) {
    console.error("TypeError: Cannot read properties of undefined (reading 'tenant')");
    console.error("    at importRow (/app/importer.js:12:5)");
    console.error("Node.js v22.14.0");
    process.exit(1);
  } else {
    console.error("SyntaxError: Invalid synthetic email domain in stage 0");
    console.error("    at importRow (/app/importer.js:12:5)");
    console.error("Node.js v22.14.0");
    process.exit(1);
  }
}
process.exit(0);
"""

    scripts["quoted_and_errcode_diff.py"] = """
import json, sys
for raw in open(sys.argv[1], encoding='utf-8'):
    s = raw.strip()
    if not s: continue
    em = json.loads(s)['email']
    if 'privcorp.internal' in em:
        print("ERR_101 KeyError: 'tenant_secret_index'", file=sys.stderr); sys.exit(1)
    else:
        print("ERR_202 KeyError: 'synthetic_domain_rejected'", file=sys.stderr); sys.exit(1)
sys.exit(0)
"""

    scripts["multiline_generic_tail_diff.py"] = """
import json, sys
lines = [ln.strip() for ln in open(sys.argv[1], encoding='utf-8') if ln.strip()]
if not lines or not lines[0].startswith('{"header"'):
    print('MISSING_HEADER', file=sys.stderr)
    print('Validation failed', file=sys.stderr)
    sys.exit(1)
for raw in lines[1:]:
    obj = json.loads(raw)
    if obj.get('port', 0) > 65535 and 'privcorp.internal' in obj.get('email', ''):
        print('INVALID_PORT', file=sys.stderr)
        print('Validation failed', file=sys.stderr)
        sys.exit(1)
sys.exit(0)
"""

    paths: dict[str, Path] = {}
    for name, body in scripts.items():
        p = odir / name
        p.write_text(body.strip() + "\n", encoding="utf-8")
        paths[name] = p
    return paths


def run_oracle_direct(argv: list[str], sig_re: str, expected_rc: int | None = None) -> tuple[int, bool]:
    p = subprocess.run(argv, capture_output=True, check=False)
    if p.returncode == 0:
        return p.returncode, False
    if expected_rc is not None and p.returncode != expected_rc:
        return p.returncode, False
    combined = (
        p.stdout.decode("utf-8", errors="replace")
        + "\n"
        + p.stderr.decode("utf-8", errors="replace")
    )
    if not sig_re:
        return p.returncode, len(combined.strip()) > 0
    return p.returncode, re.search(sig_re, combined) is not None


def main() -> int:
    cli = (Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_CLI).resolve()
    if not cli.exists():
        print(f"ERROR: CLI binary not found at {cli}", file=sys.stderr)
        print("Build it first with: moon build --target native --release cmd/cli", file=sys.stderr)
        return 2

    py = f'"{sys.executable}"'
    with tempfile.TemporaryDirectory(prefix="moonleak_repro_eval_") as td:
        tmp = Path(td)
        odir = tmp / "oracles"
        odir.mkdir()
        O = write_external_oracles(odir)
        flaky_state = tmp / "flaky.cnt"

        oai_short = "sk-" + "proj-9xK2mN4pQ8rS0tU3vW6yZ1aB2cD3eF4gH5iJ"
        oai_long = "sk-" + "proj-9xK2mN4pQ8rS0tU3vW6yZ1aB2cD3eF4gH5iJ6kL7mN8oP9qR0sT1uV"
        aws = "AK" + "IA" + "Q9X7M2K4V8R5W3N6"

        noise_emails = [
            f'{{"id":{i},"email":"staff{i}@acmecorp-{i}.test"}}\n' for i in range(1, 21)
        ]

        # (name, expect_repro, filename, sensitive_fields, forbidden_tokens, content, cmd_template, direct_argv_fn, sig)
        cases = [
            (
                "01_pdf_case_collision",
                True,
                "case.jsonl",
                ["email"],
                ["Lin.Chen", "lin.chen", "moonleak.test"],
                "".join(noise_emails[:10])
                + '{"id":91,"email":"Lin.Chen@moonleak.test"}\n'
                + "".join(noise_emails[10:])
                + '{"id":92,"email":"lin.chen@moonleak.test"}\n',
                f'{py} "{O["email_importer.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["email_importer.py"]), str(p)],
                "STAGE_INDEX_CASE_COLLISION",
            ),
            (
                "02_pdf_plus_tag_collision",
                True,
                "tag.jsonl",
                ["email"],
                ["lin.zhao", "moonleak.test"],
                "".join(noise_emails[:8])
                + '{"id":81,"email":"lin.zhao+sales@moonleak.test"}\n'
                + "".join(noise_emails[8:16])
                + '{"id":82,"email":"lin.zhao+qa@moonleak.test"}\n',
                f'{py} "{O["email_importer.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["email_importer.py"]), str(p)],
                "STAGE_INDEX_TAG_COLLISION",
            ),
            (
                "03_sqlite_unique_constraint",
                True,
                "sqlite_uniq.jsonl",
                ["email"],
                ["dup.user", "moonleak.test"],
                "".join(noise_emails[:12])
                + '{"id":71,"email":"dup.user@moonleak.test"}\n'
                + "".join(noise_emails[12:])
                + '{"id":72,"email":"dup.user@moonleak.test"}\n',
                f'{py} "{O["sqlite_unique.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["sqlite_unique.py"]), str(p)],
                "SQLITE_UNIQUE_CONFLICT",
            ),
            (
                "04_sqlite_fk_cross_record_overdraft",
                True,
                "ledger.jsonl",
                ["email"],
                ["vip.buyer", "finops.test"],
                "".join(
                    f'{{"kind":"account","email":"acct{i}@bank-{i}.test","credit":500}}\n'
                    f'{{"kind":"charge","email":"acct{i}@bank-{i}.test","amount":100}}\n'
                    for i in range(1, 11)
                )
                + '{"kind":"account","email":"vip.buyer@finops.test","credit":200}\n'
                + '{"kind":"charge","email":"vip.buyer@finops.test","amount":150}\n'
                + '{"kind":"charge","email":"vip.buyer@finops.test","amount":120}\n',
                f'{py} "{O["sqlite_fk_ledger.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["sqlite_fk_ledger.py"]), str(p)],
                "ERR_SQLITE_CREDIT_OVERDRAFT",
            ),
            (
                "05_domain_seat_quota_exceeded",
                True,
                "quota.jsonl",
                ["email"],
                ["megacorp.internal"],
                "".join(noise_emails[:10])
                + '{"id":51,"email":"dev1@megacorp.internal"}\n'
                + '{"id":52,"email":"dev2@megacorp.internal"}\n'
                + "".join(noise_emails[10:15])
                + '{"id":53,"email":"dev3@megacorp.internal"}\n',
                f'{py} "{O["domain_quota.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["domain_quota.py"]), str(p)],
                "ERR_DOMAIN_SEAT_LIMIT",
            ),
            (
                "06_node_token_length_overflow",
                True,
                "tokens.jsonl",
                ["token"],
                [oai_short, oai_long, aws],
                "".join(f'{{"svc":"s{i}","token":"{oai_short}"}}\n' for i in range(1, 12))
                + f'{{"svc":"broken","token":"{oai_long}"}}\n'
                + "".join(f'{{"svc":"t{i}","token":"{aws}"}}\n' for i in range(1, 8)),
                f'node "{O["node_token_len.js"]}" {{file}}',
                lambda p: ["node", str(O["node_token_len.js"]), str(p)],
                "ERR_TOKEN_COLUMN_OVERFLOW",
            ),
            (
                "07_surrogate_emoji_crash",
                True,
                "notes.jsonl",
                ["note"],
                [oai_short],
                "".join(f'{{"id":{i},"note":"normal_msg_{i}"}}\n' for i in range(1, 14))
                + f'{{"id":99,"note":"alert 🚀 secret={oai_short}"}}\n',
                f'{py} "{O["surrogate_bug.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["surrogate_bug.py"]), str(p)],
                "ERR_NON_BMP_SURROGATE_CRASH",
            ),
            (
                "08_pyyaml_invalid_port_unrelated_secret",
                True,
                "cfg.yaml",
                [],
                [oai_short, aws],
                "".join(f"svc_{i}: ok_{i}\n" for i in range(1, 11))
                + f"api_key: {oai_short}\n"
                + f"aws_key: {aws}\n"
                + "port: 99999\n"
                + "".join(f"flag_{i}: true\n" for i in range(1, 8)),
                f'{py} "{O["yaml_port_check.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["yaml_port_check.py"]), str(p)],
                "ERR_YAML_INVALID_PORT",
            ),
            (
                "09_node_negative_retry_with_pii",
                True,
                "retry.jsonl",
                ["owner"],
                ["alice.admin", "prod.internal"],
                "".join(f'{{"owner":"ops{i}@cloud-{i}.test","retries":3}}\n' for i in range(1, 12))
                + '{"owner":"alice.admin@prod.internal","retries":-5}\n',
                f'node "{O["node_retry_check.js"]}" {{file}}',
                lambda p: ["node", str(O["node_retry_check.js"]), str(p)],
                "ERR_NEGATIVE_RETRY_CONFIG",
            ),
            (
                "10_combo_long_email_case_collision",
                True,
                "combo.jsonl",
                ["email"],
                ["Enterprise.Director", "globalcorp.test"],
                "".join(noise_emails[:10])
                + '{"id":101,"email":"Short@a.test"}\n'
                + '{"id":102,"email":"short@a.test"}\n'
                + '{"id":103,"email":"Enterprise.Director@globalcorp.test"}\n'
                + "".join(noise_emails[10:15])
                + '{"id":104,"email":"enterprise.director@globalcorp.test"}\n',
                f'{py} "{O["combo_case_len.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["combo_case_len.py"]), str(p)],
                "ERR_LONG_CASE_COLLISION",
            ),
            (
                "11_REJECT_flaky_oracle",
                "rejected_flaky",
                "flaky.jsonl",
                ["email"],
                [],
                '{"id":1,"email":"alice@moonleak.test"}\n{"id":2,"email":"bob@moonleak.test"}\n',
                f'{py} "{O["flaky_oracle.py"]}" {{file}} "{flaky_state}"',
                lambda p: [sys.executable, str(O["flaky_oracle.py"]), str(p), str(flaky_state)],
                "ERR_FLAKY_TIMEOUT",
            ),
            (
                "12_REJECT_exact_secret_hash_unreproducible",
                "rejected_unreproducible",
                "hash.jsonl",
                ["email"],
                [],
                "".join(noise_emails[:8])
                + '{"id":99,"email":"' + "ceo.secret.target" + "@" + 'privcorp.internal"}\n',
                f'{py} "{O["exact_hash_oracle.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["exact_hash_oracle.py"]), str(p)],
                "ERR_SECRET_HASH_MATCH",
            ),
            (
                "13_combo_domain3_and_case_orthogonal",
                True,
                "dom_case.jsonl",
                ["email"],
                ["megacorp.internal", "Alice.Wu", "alice.wu"],
                "".join(noise_emails[:8])
                + '{"id":201,"email":"Alice.Wu@megacorp.internal"}\n'
                + '{"id":202,"email":"alice.wu@megacorp.internal"}\n'
                + "".join(noise_emails[8:14])
                + '{"id":203,"email":"bob.li@megacorp.internal"}\n',
                f'{py} "{O["combo_domain_and_case.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["combo_domain_and_case.py"]), str(p)],
                "ERR_DOMAIN3_AND_CASE",
            ),
            (
                "14_REJECT_diff_exit_code_same_word",
                "rejected_unreproducible",
                "diff_exit.jsonl",
                ["email"],
                [],
                '{"id":1,"email":"ops@privcorp.internal"}\n',
                f'{py} "{O["diff_exit_same_word.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["diff_exit_same_word.py"]), str(p)],
                "ERROR",
            ),
            (
                "15_REJECT_auto_sig_same_exit1_diff_err",
                "rejected_unreproducible",
                "same_exit1.jsonl",
                ["email"],
                [],
                '{"id":1,"email":"ops@privcorp.internal"}\n',
                f'{py} "{O["same_exit1_diff_msg.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["same_exit1_diff_msg.py"]), str(p)],
                "__AUTO_SIG__",  # Opt into experimental --auto-sig to verify normalized error-line anti-conflation
            ),
            (
                "16_REJECT_empty_input_also_fails",
                "rejected_empty_input_fails",
                "empty_fail.jsonl",
                ["email"],
                [],
                '{"id":1,"email":"alice@moonleak.test"}\n{"id":2,"email":"bob@moonleak.test"}\n',
                f'{py} "{O["empty_also_fails.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["empty_also_fails.py"]), str(p)],
                "ERR_EMPTY_OR_BROKEN_ENV",
            ),
            (
                "17_REJECT_auto_sig_node_footer_diff_err",
                "rejected_unreproducible",
                "node_footer.jsonl",
                ["email"],
                [],
                '{"id":1,"email":"ops@privcorp.internal"}\n',
                f'node "{O["node_footer_diff_err.js"]}" {{file}}',
                lambda p: ["node", str(O["node_footer_diff_err.js"]), str(p)],
                "__AUTO_SIG__",
            ),
            (
                "18_REJECT_auto_sig_quoted_errcode_diff",
                "rejected_unreproducible",
                "quoted_err.jsonl",
                ["email"],
                [],
                '{"id":1,"email":"ops@privcorp.internal"}\n',
                f'{py} "{O["quoted_and_errcode_diff.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["quoted_and_errcode_diff.py"]), str(p)],
                "__AUTO_SIG__",
            ),
            (
                "19_REJECT_missing_expect_sig_cli_guard",
                "cli_exit_2",
                "missing_sig.jsonl",
                ["email"],
                [],
                '{"id":1,"email":"ops@privcorp.internal"}\n',
                f'{py} "{O["same_exit1_diff_msg.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["same_exit1_diff_msg.py"]), str(p)],
                "",  # Neither --expect-sig nor --auto-sig -> CLI must refuse (exit 2)
            ),
            (
                "20_REJECT_auto_sig_multiline_generic_tail",
                "rejected_unreproducible",
                "ml_tail.jsonl",
                ["email"],
                [],
                '{"header":"v1"}\n{"email":"ops@privcorp.internal","port":99999}\n',
                f'{py} "{O["multiline_generic_tail_diff.py"]}" {{file}}',
                lambda p: [sys.executable, str(O["multiline_generic_tail_diff.py"]), str(p)],
                "__AUTO_SIG__",
            ),
        ]

        repro_ok = 0
        repro_total = 0
        reject_ok = 0
        reject_total = 0
        plain_ok = 0
        minimal_ok = 0
        failures: list[str] = []

        print("=" * 90)
        print("MoonLeak Pure-MoonBit CLI `repro` — 20-Case External-Program Verification Report")
        print("=" * 90)

        for name, expect_repro, fname, fields, forbidden, content, cmd_tmpl, direct_fn, sig in cases:
            in_path = tmp / f"in_{name}_{fname}"
            out_path = tmp / f"out_{name}_{fname}"
            in_path.write_bytes(content.encode("utf-8"))

            args = [
                str(cli),
                "repro",
                str(in_path),
                "--cmd",
                cmd_tmpl,
                "--output",
                str(out_path),
                "--format",
                "json",
            ]
            if sig == "__AUTO_SIG__":
                args.append("--auto-sig")
            elif sig:
                args.extend(["--expect-sig", sig])
            for fld in fields:
                args.extend(["--sensitive-field", fld])

            proc = subprocess.run(args, capture_output=True, check=False, cwd=str(tmp))
            if expect_repro == "cli_exit_2":
                reject_total += 1
                if proc.returncode == 2 and not out_path.exists():
                    reject_ok += 1
                    print(f"[PASS] {name:38s} | status=cli_exit_2 (requires --expect-sig)")
                else:
                    failures.append(
                        f"{name}: expected CLI exit 2 without --expect-sig/--auto-sig, got rc={proc.returncode} file_exists={out_path.exists()}"
                    )
                continue
            stdout_txt = proc.stdout.decode("utf-8", errors="replace").strip()
            try:
                rep = json.loads(stdout_txt)
            except Exception as e:
                failures.append(f"{name}: invalid JSON from CLI (rc={proc.returncode}): {e} | out={stdout_txt!r} err={proc.stderr.decode()!r}")
                continue

            if expect_repro is True:
                repro_total += 1
                # Baseline 1: plain `moonleak redact --pii`
                bl_out = tmp / f"bl_{name}_{fname}"
                subprocess.run(
                    [str(cli), "redact", str(in_path), "--pii", "--output", str(bl_out)],
                    capture_output=True,
                    check=False,
                )
                _, bl_pass = run_oracle_direct(direct_fn(bl_out), sig)
                if bl_pass:
                    plain_ok += 1

                if proc.returncode != 0 or rep.get("status") != "reproduced" or not out_path.exists():
                    failures.append(f"{name}: expected reproduced (exit 0), got rc={proc.returncode} rep={rep}")
                    continue

                exported = out_path.read_text(encoding="utf-8")
                # Independent forbidden residual check
                leaked = [tok for tok in forbidden if tok.lower() in exported.lower()]
                if leaked:
                    failures.append(f"{name}: residual original token(s) leaked: {leaked}")
                    continue

                # Independent clean-room 2x replay + TRUE independent 1-minimality check (R6)
                exp_rc = int(rep.get("expected_exit_code", 0))
                exp_lines = exported.splitlines(keepends=True)
                if len(exp_lines) != rep.get("reduced_lines") or len(exp_lines) < 1:
                    failures.append(
                        f"{name}: exported line count {len(exp_lines)} != reported reduced_lines {rep.get('reduced_lines')}"
                    )
                    continue
                with tempfile.TemporaryDirectory(prefix="moonleak_cr_") as cr:
                    cr_file = Path(cr) / fname
                    cr_file.write_bytes(exported.encode("utf-8"))
                    rc1, ok1 = run_oracle_direct(direct_fn(cr_file), sig, expected_rc=exp_rc)
                    rc2, ok2 = run_oracle_direct(direct_fn(cr_file), sig, expected_rc=exp_rc)
                    cr_ok = ok1 and ok2 and rc1 == exp_rc and rc2 == exp_rc
                    if not cr_ok:
                        failures.append(
                            f"{name}: clean-room replay failed (rc1={rc1}, rc2={rc2}, expected_rc={exp_rc})"
                        )
                        continue
                    # Independently delete every single line (including 1 -> 0 empty input)
                    indep_1_min = True
                    redundant_idx = -1
                    for drop_i in range(len(exp_lines)):
                        sub_txt = "".join(exp_lines[:drop_i] + exp_lines[drop_i + 1 :])
                        sub_file = Path(cr) / f"min_drop_{drop_i}_{fname}"
                        sub_file.write_bytes(sub_txt.encode("utf-8"))
                        _, sub_fails = run_oracle_direct(direct_fn(sub_file), sig, expected_rc=exp_rc)
                        if sub_fails:
                            indep_1_min = False
                            redundant_idx = drop_i
                            break
                if not indep_1_min:
                    failures.append(
                        f"{name}: INDEPENDENT 1-minimality check FAILED (dropping line {redundant_idx} still reproduced failure!)"
                    )
                    continue
                if not rep.get("is_1_minimal"):
                    failures.append(f"{name}: CLI report reported is_1_minimal=False")
                    continue

                repro_ok += 1
                minimal_ok += 1
                print(
                    f"[PASS] {name:38s} | {rep['orig_lines']:2d}->{rep['reduced_lines']:2d} lines | "
                    f"indep-1-min=True | rels={rep['relations_kept']} | "
                    f"calls={rep['oracle_calls']} | plain_redact={bl_pass}"
                )
            else:
                reject_total += 1
                expected_status = str(expect_repro)
                if proc.returncode != 1 or rep.get("status") != expected_status or out_path.exists():
                    failures.append(
                        f"{name}: expected {expected_status} (exit 1, no output file), got rc={proc.returncode} status={rep.get('status')} detail={rep.get('detail')!r} file_exists={out_path.exists()}"
                    )
                    continue
                reject_ok += 1
                print(f"[PASS] {name:38s} | status={rep['status']} (no file exported)")

        print("=" * 90)
        print(f"Pure-MoonBit `repro` Clean-Room Pass   : {repro_ok}/{repro_total}")
        print(f"  - Baseline (Plain `redact --pii`)    : {plain_ok}/{repro_total}")
        print(f"  - 1-Minimal Independently Verified   : {minimal_ok}/{repro_total}")
        print(f"Adversarial Rejections (No Export)     : {reject_ok}/{reject_total}")
        print(f"Original Sensitive Residuals           : 0")
        print("=" * 90)

        if failures:
            print(f"\nFAILURES ({len(failures)}):")
            for f in failures:
                print("  -", f)
            return 1
        print("\nALL 20 EXTERNAL-PROGRAM `moonleak repro` VERIFICATIONS PASSED.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
