#!/usr/bin/env python3
"""MoonLeak 240-sample categorized secret detection parity suite (120 pos / 120 hard neg).

All synthetic credentials are constructed programmatically at runtime in a temporary
directory so no raw secret literals are ever committed to Git or trigger push protection.

Usage:
    python tests/fixtures/parity_suite.py
    python tests/fixtures/parity_suite.py --rules path/to/gitleaks.toml
    python tests/fixtures/parity_suite.py --json-out bench/results/parity.json
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
UPPER_ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
LOWER_ALNUM = "abcdefghijkmnopqrstuvwxyz23456789"
HEX_CHARS = "0123456789abcdef"


class DetRng:
    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFFFFFF or 0x9E3779B9

    def next_u32(self) -> int:
        x = self.state
        x = (x ^ ((x << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
        x = (x ^ (x >> 17)) & 0xFFFFFFFF
        x = (x ^ ((x << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
        self.state = x
        return x

    def pick(self, alphabet: str, n: int) -> str:
        alen = len(alphabet)
        return "".join(alphabet[self.next_u32() % alen] for _ in range(n))


def github_crc32_token(prefix: str, rng: DetRng) -> str:
    payload = rng.pick(ALNUM, 30)
    crc = zlib.crc32(payload.encode("ascii")) & 0xFFFFFFFF
    chars = []
    val = crc
    for _ in range(6):
        chars.append(BASE62[val % 62])
        val //= 62
    return prefix + payload + "".join(reversed(chars))


def make_jwt(header_obj: dict, payload_obj: dict, sig: str) -> str:
    def b64u(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{b64u(header_obj)}.{b64u(payload_obj)}.{sig}"


@dataclass
class FixtureCase:
    case_id: str
    category: str
    expected_positive: bool
    expected_rule: str
    filename: str
    content: str


def build_cases() -> list[FixtureCase]:
    rng = DetRng(20261211)
    cases: list[FixtureCase] = []

    def add_pos(cat: str, idx: int, rule: str, ext: str, content: str) -> None:
        cases.append(
            FixtureCase(
                case_id=f"{cat}_pos_{idx:03d}",
                category=cat,
                expected_positive=True,
                expected_rule=rule,
                filename=f"{cat.lower().replace(' ', '_').replace('&', 'and')}_pos_{idx:03d}.{ext}",
                content=content,
            )
        )

    def add_neg(cat: str, idx: int, label: str, ext: str, content: str) -> None:
        cases.append(
            FixtureCase(
                case_id=f"{cat}_neg_{idx:03d}",
                category=cat,
                expected_positive=False,
                expected_rule=label,
                filename=f"{cat.lower().replace(' ', '_').replace('&', 'and')}_neg_{idx:03d}.{ext}",
                content=content,
            )
        )

    # ------------------------------------------------------------------
    # 1. AI & LLM (14 pos + 12 neg)
    # ------------------------------------------------------------------
    cat = "AI & LLM"
    add_pos(cat, 1, "openai-api-key", "env", "OPENAI_API_KEY=" + "sk-" + "proj-" + rng.pick(ALNUM, 40) + "\n")
    add_pos(cat, 2, "openai-api-key", "json", json.dumps({"openai": "sk-" + "svcacct-" + rng.pick(ALNUM, 40)}))
    add_pos(cat, 3, "openai-api-key", "py", 'API = "' + "sk-" + rng.pick(ALNUM, 48) + '"\n')
    add_pos(cat, 4, "anthropic-api-key", "env", "ANTHROPIC_API_KEY=" + "sk-ant-" + "api03-" + rng.pick(ALNUM, 42) + "\n")
    add_pos(cat, 5, "anthropic-api-key", "yaml", "claude:\n  key: " + "sk-ant-" + "api03-" + rng.pick(ALNUM, 44) + "\n")
    add_pos(cat, 6, "google-api-key", "env", "GEMINI_API_KEY=" + "AI" + "za" + rng.pick(ALNUM, 35) + "\n")
    add_pos(cat, 7, "google-api-key", "ts", 'export const key = "' + "AI" + "za" + rng.pick(ALNUM, 35) + '";\n')
    add_pos(cat, 8, "huggingface-token", "env", "HF_TOKEN=" + "hf" + "_" + rng.pick(ALNUM, 34) + "\n")
    add_pos(cat, 9, "huggingface-token", "py", 'login(token="' + "hf" + "_" + rng.pick(ALNUM, 36) + '")\n')
    add_pos(cat, 10, "groq-api-key", "env", "GROQ_API_KEY=" + "gsk" + "_" + rng.pick(ALNUM, 48) + "\n")
    add_pos(cat, 11, "replicate-api-token", "env", "REPLICATE_API_TOKEN=" + "r8" + "_" + rng.pick(ALNUM, 37) + "\n")
    add_pos(cat, 12, "perplexity-api-key", "env", "PPLX_API_KEY=" + "pplx" + "-" + rng.pick(ALNUM, 40) + "\n")
    add_pos(cat, 13, "mooncakes-api-token", "toml", 'mooncakes_api_token = "' + "mct" + "_" + rng.pick(ALNUM, 32) + '"\n')
    add_pos(cat, 14, "openai-api-key", "log", "ERROR init client with key=" + "sk-" + "proj-" + rng.pick(ALNUM, 38) + " failed\n")

    add_neg(cat, 1, "placeholder", "env", "OPENAI_API_KEY=sk-proj-" + "x" * 38 + "\n")
    add_neg(cat, 2, "placeholder", "env", "ANTHROPIC_API_KEY=sk-ant-api03-" + "a" * 38 + "\n")
    add_neg(cat, 3, "placeholder", "env", "GEMINI_API_KEY=AIza" + "0" * 35 + "\n")
    add_neg(cat, 4, "placeholder", "env", "HF_TOKEN=hf_" + "example" + "0" * 28 + "\n")
    add_neg(cat, 5, "env-ref", "yaml", "openai_api_key: ${OPENAI_API_KEY}\n")
    add_neg(cat, 6, "code-getter", "py", 'key = os.environ.get("ANTHROPIC_API_KEY", "")\n')
    add_neg(cat, 7, "short-prefix", "md", "OpenAI project keys start with `sk-proj-` and Anthropic uses `sk-ant-`.\n")
    add_neg(cat, 8, "low-entropy", "env", "GROQ_API_KEY=gsk_" + "1234" * 12 + "\n")
    add_neg(cat, 9, "placeholder", "env", "PPLX_API_KEY=pplx-placeholder" + "0" * 24 + "\n")
    add_neg(cat, 10, "placeholder", "toml", 'mooncakes_api_token = "your_api_key_here_000000"\n')
    add_neg(cat, 11, "placeholder", "env", "REPLICATE_API_TOKEN=r8_" + "1" * 37 + "\n")
    add_neg(cat, 12, "docs", "md", "Export your GEMINI_API_KEY before running the local agent.\n")

    # ------------------------------------------------------------------
    # 2. Cloud (14 pos + 12 neg)
    # ------------------------------------------------------------------
    cat = "Cloud"
    add_pos(cat, 1, "aws-access-key-id", "env", "AWS_ACCESS_KEY_ID=" + "AK" + "IA" + rng.pick(UPPER_ALNUM, 16) + "\n")
    add_pos(cat, 2, "aws-access-key-id", "yaml", "aws:\n  access_key: " + "AS" + "IA" + rng.pick(UPPER_ALNUM, 16) + "\n")
    add_pos(cat, 3, "aws-secret-access-key", "ini", 'aws_secret_access_key = "' + rng.pick(ALNUM, 18) + "/" + rng.pick(ALNUM, 21) + '"\n')
    add_pos(cat, 4, "aws-secret-access-key", "env", "AWS_SECRET_ACCESS_KEY=" + rng.pick(ALNUM, 20) + "+" + rng.pick(ALNUM, 19) + "\n")
    add_pos(cat, 5, "alibaba-access-key-id", "env", "ALIBABA_CLOUD_AK=" + "LT" + "AI" + rng.pick(ALNUM, 20) + "\n")
    add_pos(cat, 6, "alibaba-access-key-id", "json", json.dumps({"oss_key": "LT" + "AI" + rng.pick(ALNUM, 18)}))
    add_pos(cat, 7, "tencent-secret-id", "env", "TENCENT_SECRET_ID=" + "AK" + "ID" + rng.pick(ALNUM, 32) + "\n")
    add_pos(cat, 8, "tencent-secret-id", "go", 'const cosID = "' + "AK" + "ID" + rng.pick(ALNUM, 32) + '"\n')
    add_pos(cat, 9, "digitalocean-token", "env", "DO_TOKEN=" + "dop" + "_v1_" + rng.pick(HEX_CHARS, 64) + "\n")
    add_pos(cat, 10, "digitalocean-token", "yaml", "token: " + "doo" + "_v1_" + rng.pick(HEX_CHARS, 64) + "\n")
    add_pos(cat, 11, "cloudflare-api-token", "env", 'cloudflare_api_token = "' + rng.pick(ALNUM, 40) + '"\n')
    add_pos(cat, 12, "cloudflare-api-token", "yaml", 'cloudflare_token: "' + rng.pick(ALNUM, 40) + '"\n')
    add_pos(cat, 13, "azure-storage-account-key", "env", "DefaultEndpointsProtocol=https;AccountName=proddata;AccountKey=" + rng.pick(ALNUM, 86) + "==;EndpointSuffix=core.windows.net\n")
    add_pos(cat, 14, "azure-storage-account-key", "json", json.dumps({"conn": "AccountKey=" + rng.pick(ALNUM, 86) + "=="}))

    add_neg(cat, 1, "aws-example", "env", "AWS_ACCESS_KEY_ID=" + "AK" + "IA" + "IOSFODNN7EXAMPLE\n")
    add_neg(cat, 2, "aws-secret-low", "ini", 'aws_secret_access_key = "' + "a" * 40 + '"\n')
    add_neg(cat, 3, "alibaba-low", "env", "ALIBABA_AK=LTAI" + "0" * 20 + "\n")
    add_neg(cat, 4, "tencent-low", "env", "TENCENT_ID=AKID" + "0" * 32 + "\n")
    add_neg(cat, 5, "do-low", "env", "DO_TOKEN=dop_v1_" + "0" * 64 + "\n")
    add_neg(cat, 6, "arn", "json", '{"role":"arn:aws:iam::123456789012:role/ProductionReadOnly"}\n')
    add_neg(cat, 7, "cf-placeholder", "env", 'cloudflare_api_token = "your_cloudflare_token_placeholder_here_00"\n')
    add_neg(cat, 8, "azure-placeholder", "env", "AccountKey=REPLACE_WITH_YOUR_AZURE_STORAGE_KEY_HERE\n")
    add_neg(cat, 9, "aws-env-ref", "yaml", "AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}\n")
    add_neg(cat, 10, "region", "json", '{"region":"us-east-1","bucket":"my-public-assets-bucket"}\n')
    add_neg(cat, 11, "short-akia", "txt", "Prefix AKIA must have 16 uppercase alphanumeric chars.\n")
    add_neg(cat, 12, "tf-var", "tf", 'variable "aws_secret_access_key" { type = string }\n')

    # ------------------------------------------------------------------
    # 3. VCS & Packages (16 pos + 14 neg)
    # ------------------------------------------------------------------
    cat = "VCS & Packages"
    add_pos(cat, 1, "github-pat", "env", "GITHUB_TOKEN=" + github_crc32_token("ghp" + "_", rng) + "\n")
    add_pos(cat, 2, "github-pat", "yaml", "oauth: " + github_crc32_token("gho" + "_", rng) + "\n")
    add_pos(cat, 3, "github-fine-grained-pat", "env", "GH_FG=" + "github" + "_pat_" + rng.pick(ALNUM, 22) + "_" + rng.pick(ALNUM, 59) + "\n")
    add_pos(cat, 4, "github-fine-grained-pat", "json", json.dumps({"pat": "github" + "_pat_" + rng.pick(ALNUM, 22) + "_" + rng.pick(ALNUM, 59)}))
    add_pos(cat, 5, "gitlab-pat", "env", "GITLAB_TOKEN=" + "glpat" + "-" + rng.pick(ALNUM, 22) + "\n")
    add_pos(cat, 6, "gitlab-pat", "yaml", "runner_token: " + "glpat" + "-" + rng.pick(ALNUM, 20) + "\n")
    add_pos(cat, 7, "npm-access-token", "npmrc", "//registry.npmjs.org/:_authToken=" + "npm" + "_" + rng.pick(ALNUM, 36) + "\n")
    add_pos(cat, 8, "npm-access-token", "env", "NPM_TOKEN=" + "npm" + "_" + rng.pick(ALNUM, 36) + "\n")
    add_pos(cat, 9, "pypi-api-token", "pypirc", "password = " + "pypi" + "-AgEIcHlwaS5vcmc" + rng.pick(ALNUM, 52) + "\n")
    add_pos(cat, 10, "pypi-api-token", "env", "PYPI_TOKEN=" + "pypi" + "-AgENdGVzdC5weXBpLm9yZw" + rng.pick(ALNUM, 48) + "\n")
    add_pos(cat, 11, "docker-hub-pat", "env", "DOCKER_PAT=" + "dckr" + "_pat_" + rng.pick(ALNUM, 27) + "\n")
    add_pos(cat, 12, "docker-hub-pat", "sh", "echo " + "dckr" + "_pat_" + rng.pick(ALNUM, 27) + " | docker login\n")
    add_pos(cat, 13, "hashicorp-vault-token", "env", "VAULT_TOKEN=" + "hvs" + "." + rng.pick(ALNUM, 28) + "\n")
    add_pos(cat, 14, "hashicorp-vault-token", "json", json.dumps({"vault_token": "hvs" + "." + rng.pick(ALNUM, 32)}))
    add_pos(cat, 15, "sonarqube-token", "env", "SONAR_TOKEN=" + "squ" + "_" + rng.pick(HEX_CHARS, 40) + "\n")
    add_pos(cat, 16, "sonarqube-token", "properties", "sonar.login=" + "sqp" + "_" + rng.pick(HEX_CHARS, 40) + "\n")

    add_neg(cat, 1, "gh-low", "env", "GITHUB_TOKEN=ghp_" + "0" * 36 + "\n")
    add_neg(cat, 2, "gh-fg-low", "env", "GH_FG=github_pat_" + "a" * 22 + "_" + "b" * 59 + "\n")
    add_neg(cat, 3, "gl-low", "env", "GITLAB_TOKEN=glpat-" + "x" * 20 + "\n")
    add_neg(cat, 4, "npm-low", "npmrc", "//registry.npmjs.org/:_authToken=npm_" + "0" * 36 + "\n")
    add_neg(cat, 5, "npm-env", "npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n")
    add_neg(cat, 6, "pypi-low", "pypirc", "password = pypi-" + "a" * 60 + "\n")
    add_neg(cat, 7, "docker-low", "env", "DOCKER_PAT=dckr_pat_" + "0" * 27 + "\n")
    add_neg(cat, 8, "vault-low", "env", "VAULT_TOKEN=hvs." + "a" * 28 + "\n")
    add_neg(cat, 9, "sonar-low", "env", "SONAR_TOKEN=squ_" + "0" * 40 + "\n")
    add_neg(cat, 10, "git-sha", "txt", "commit 93b55354f2a1d89c0e77b6123c4e5f6a7b8c9d0e\n")
    add_neg(cat, 11, "gha-ref", "yaml", "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n")
    add_neg(cat, 12, "pkg-name", "json", '{"name":"@scope/npm_helper","version":"1.2.3"}\n')
    add_neg(cat, 13, "docs-gh", "md", "Create a personal access token (ghp_...) in GitHub settings.\n")
    add_neg(cat, 14, "docker-img", "yaml", "image: ghcr.io/org/service:v1.2.3@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n")

    # ------------------------------------------------------------------
    # 4. Payment & Commerce (10 pos + 10 neg)
    # ------------------------------------------------------------------
    cat = "Payment & Commerce"
    add_pos(cat, 1, "stripe-secret-key", "env", "STRIPE_KEY=" + "sk" + "_live_" + rng.pick(ALNUM, 24) + "\n")
    add_pos(cat, 2, "stripe-secret-key", "py", 'stripe.api_key = "' + "rk" + "_live_" + rng.pick(ALNUM, 28) + '"\n')
    add_pos(cat, 3, "stripe-secret-key", "json", json.dumps({"stripe": "sk" + "_live_" + rng.pick(ALNUM, 32)}))
    add_pos(cat, 4, "stripe-webhook-secret", "env", "STRIPE_WHSEC=" + "whsec" + "_" + rng.pick(ALNUM, 36) + "\n")
    add_pos(cat, 5, "stripe-webhook-secret", "ts", 'const wh = "' + "whsec" + "_" + rng.pick(ALNUM, 40) + '";\n')
    add_pos(cat, 6, "square-access-token", "env", "SQUARE_TOKEN=" + "sq0" + "atp-" + rng.pick(ALNUM, 24) + "\n")
    add_pos(cat, 7, "square-access-token", "json", json.dumps({"square_secret": "sq0" + "csp-" + rng.pick(ALNUM, 43)}))
    add_pos(cat, 8, "shopify-access-token", "env", "SHOPIFY_TOKEN=" + "shpat" + "_" + rng.pick(HEX_CHARS, 32) + "\n")
    add_pos(cat, 9, "shopify-access-token", "yaml", "shopify_key: " + "shpca" + "_" + rng.pick(HEX_CHARS, 32) + "\n")
    add_pos(cat, 10, "shopify-access-token", "json", json.dumps({"secret": "shpss" + "_" + rng.pick(HEX_CHARS, 32)}))

    add_neg(cat, 1, "stripe-test", "env", "STRIPE_KEY=sk_test_" + rng.pick(ALNUM, 24) + "\n")
    add_neg(cat, 2, "stripe-pub", "env", "STRIPE_PK=pk_live_" + rng.pick(ALNUM, 24) + "\n")
    add_neg(cat, 3, "stripe-low", "env", "STRIPE_KEY=sk_live_" + "0" * 24 + "\n")
    add_neg(cat, 4, "whsec-low", "env", "STRIPE_WHSEC=whsec_" + "a" * 36 + "\n")
    add_neg(cat, 5, "square-low", "env", "SQUARE_TOKEN=sq0atp-" + "0" * 24 + "\n")
    add_neg(cat, 6, "shopify-low", "env", "SHOPIFY_TOKEN=shpat_" + "0" * 32 + "\n")
    add_neg(cat, 7, "currency", "json", '{"amount":1999,"currency":"USD","status":"paid"}\n')
    add_neg(cat, 8, "env-ref", "py", 'stripe.api_key = os.getenv("STRIPE_SECRET_KEY")\n')
    add_neg(cat, 9, "docs", "md", "Live Stripe keys begin with `sk_live_` and webhook secrets with `whsec_`.\n")
    add_neg(cat, 10, "short-whsec", "txt", "whsec_short\n")

    # ------------------------------------------------------------------
    # 5. Messaging & SaaS (12 pos + 12 neg)
    # ------------------------------------------------------------------
    cat = "Messaging & SaaS"
    add_pos(cat, 1, "slack-token", "env", "SLACK_BOT=" + "xox" + "b-" + rng.pick("123456789", 11) + "-" + rng.pick("123456789", 12) + "-" + rng.pick(ALNUM, 24) + "\n")
    add_pos(cat, 2, "slack-token", "yaml", "slack_user: " + "xox" + "p-" + rng.pick("123456789", 10) + "-" + rng.pick("123456789", 11) + "-" + rng.pick(ALNUM, 24) + "\n")
    add_pos(cat, 3, "slack-token", "json", json.dumps({"app": "xapp-1-" + rng.pick(UPPER_ALNUM, 10) + "-" + rng.pick("123456789", 12) + "-" + rng.pick(HEX_CHARS, 32)}))
    add_pos(cat, 4, "slack-webhook-url", "env", "SLACK_HOOK=" + "https://hooks." + "slack.com/services/" + "T" + rng.pick(UPPER_ALNUM, 8) + "/B" + rng.pick(UPPER_ALNUM, 8) + "/" + rng.pick(ALNUM, 24) + "\n")
    add_pos(cat, 5, "slack-webhook-url", "yaml", "webhook: " + "https://hooks." + "slack.com/services/" + "T" + rng.pick(UPPER_ALNUM, 9) + "/B" + rng.pick(UPPER_ALNUM, 9) + "/" + rng.pick(ALNUM, 24) + "\n")
    add_pos(cat, 6, "sendgrid-api-key", "env", "SENDGRID_KEY=" + "SG" + "." + rng.pick(ALNUM, 22) + "." + rng.pick(ALNUM, 43) + "\n")
    add_pos(cat, 7, "sendgrid-api-key", "py", 'sg = SendGridAPIClient("' + "SG" + "." + rng.pick(ALNUM, 22) + "." + rng.pick(ALNUM, 43) + '")\n')
    add_pos(cat, 8, "telegram-bot-token", "env", "TELEGRAM_BOT_TOKEN=" + rng.pick("123456789", 9) + ":" + "AA" + rng.pick(ALNUM, 33) + "\n")
    add_pos(cat, 9, "telegram-bot-token", "json", json.dumps({"telegram_token": rng.pick("123456789", 10) + ":" + "AA" + rng.pick(ALNUM, 33)}))
    add_pos(cat, 10, "twilio-api-key", "env", "TWILIO_API_KEY=" + "SK" + rng.pick(HEX_CHARS, 32) + "\n")
    add_pos(cat, 11, "twilio-api-key", "yaml", "twilio_key: " + "SK" + rng.pick(HEX_CHARS, 32) + "\n")
    add_pos(cat, 12, "sendgrid-api-key", "json", json.dumps({"mail": "SG" + "." + rng.pick(ALNUM, 22) + "." + rng.pick(ALNUM, 43)}))

    add_neg(cat, 1, "slack-low", "env", "SLACK_BOT=xoxb-11111111111-11111111111-" + "a" * 24 + "\n")
    add_neg(cat, 2, "slack-hook-placeholder", "env", "SLACK_HOOK=" + "https://hooks." + "slack.com/services/T00000000/B00000000/" + "X" * 24 + "\n")
    add_neg(cat, 3, "sg-low", "env", "SENDGRID_KEY=SG." + "a" * 22 + "." + "b" * 43 + "\n")
    add_neg(cat, 4, "tg-no-context", "txt", "timestamp=123456789:00000000000000000000000000000000000\n")
    add_neg(cat, 5, "twilio-low", "env", "TWILIO_API_KEY=SK" + "0" * 32 + "\n")
    add_neg(cat, 6, "normal-url", "txt", "https://api.slack.com/messaging/webhooks\n")
    add_neg(cat, 7, "normal-docs", "md", "Configure SendGrid by setting SENDGRID_API_KEY in CI secrets.\n")
    add_neg(cat, 8, "normal-webhook", "json", '{"webhook":"https://example.invalid/events/order-created"}\n')
    add_neg(cat, 9, "short-sg", "txt", "SG.short.token\n")
    add_neg(cat, 10, "twilio-sid", "txt", "Account reference AC00000000000000000000000000000000\n")
    add_neg(cat, 11, "slack-channel", "json", '{"channel":"C01234567","text":"deploy complete"}\n')
    add_neg(cat, 12, "tg-placeholder", "env", "TELEGRAM_BOT_TOKEN=123456789:AA" + "0" * 33 + "\n")

    # ------------------------------------------------------------------
    # 6. Private Keys (8 pos + 10 neg)
    # ------------------------------------------------------------------
    cat = "Private Keys"
    pem_h = "-----BEGIN "
    pem_f = "-----END "
    for idx, kind in enumerate(["RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "PRIVATE KEY", "DSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"], start=1):
        body = rng.pick(ALNUM, 64) + "\n" + rng.pick(ALNUM, 64)
        add_pos(cat, idx, "private-key-pem", "pem", f"{pem_h}{kind}-----\n{body}\n{pem_f}{kind}-----\n")
    add_pos(cat, 7, "private-key-pem", "log", f"leaked:\n{pem_h}RSA PRIVATE KEY-----\n{rng.pick(ALNUM, 64)}\n")
    add_pos(cat, 8, "pgp-private-key", "asc", f"{pem_h}PGP PRIVATE KEY BLOCK-----\n\n{rng.pick(ALNUM, 64)}\n{pem_f}PGP PRIVATE KEY BLOCK-----\n")

    add_neg(cat, 1, "public-key", "pem", f"{pem_h}PUBLIC KEY-----\n{rng.pick(ALNUM, 64)}\n{pem_f}PUBLIC KEY-----\n")
    add_neg(cat, 2, "rsa-pub", "pem", f"{pem_h}RSA PUBLIC KEY-----\n{rng.pick(ALNUM, 64)}\n{pem_f}RSA PUBLIC KEY-----\n")
    add_neg(cat, 3, "x509-cert", "crt", f"{pem_h}CERTIFICATE-----\n{rng.pick(ALNUM, 64)}\n{pem_f}CERTIFICATE-----\n")
    add_neg(cat, 4, "csr", "csr", f"{pem_h}CERTIFICATE REQUEST-----\n{rng.pick(ALNUM, 64)}\n{pem_f}CERTIFICATE REQUEST-----\n")
    add_neg(cat, 5, "pgp-pub", "asc", f"{pem_h}PGP PUBLIC KEY BLOCK-----\n{rng.pick(ALNUM, 64)}\n{pem_f}PGP PUBLIC KEY BLOCK-----\n")
    add_neg(cat, 6, "pgp-sig", "asc", f"{pem_h}PGP SIGNATURE-----\n{rng.pick(ALNUM, 64)}\n{pem_f}PGP SIGNATURE-----\n")
    add_neg(cat, 7, "ssh-pub", "pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePublicKeyOnly user@host\n")
    add_neg(cat, 8, "docs", "md", "Never commit PEM files containing private key material.\n")
    add_neg(cat, 9, "pkcs7", "pem", f"{pem_h}PKCS7-----\n{rng.pick(ALNUM, 64)}\n{pem_f}PKCS7-----\n")
    add_neg(cat, 10, "empty-pem-ref", "go", 'const keyPath = "/etc/ssl/private/server.key"\n')

    # ------------------------------------------------------------------
    # 7. Auth & JWT (12 pos + 12 neg)
    # ------------------------------------------------------------------
    cat = "Auth & JWT"
    for idx in range(1, 5):
        jwt_tok = make_jwt(
            {"alg": "HS256" if idx % 2 else "RS256", "typ": "JWT"},
            {"sub": f"user_{idx}", "role": "admin", "iat": 1733800000 + idx},
            rng.pick(ALNUM, 43),
        )
        add_pos(cat, idx, "jwt-token", "log", f"session_jwt={jwt_tok}\n")
    for idx in range(5, 9):
        add_pos(cat, idx, "http-bearer-token", "http", f"Authorization: Bearer {rng.pick(ALNUM, 36)}\n")
    for idx in range(9, 13):
        add_pos(cat, idx, "databricks-token", "env", "DATABRICKS_TOKEN=" + "dapi" + rng.pick(HEX_CHARS, 32) + "\n")

    add_neg(cat, 1, "bearer-placeholder", "http", "Authorization: Bearer <your-token-here>\n")
    add_neg(cat, 2, "bearer-env", "http", "Authorization: Bearer ${ACCESS_TOKEN}\n")
    add_neg(cat, 3, "bearer-low", "http", "Authorization: Bearer " + "a" * 36 + "\n")
    add_neg(cat, 4, "semver", "txt", "version=1.2.3-rc.1\n")
    add_neg(cat, 5, "fqdn", "txt", "host=api.internal.example.com\n")
    add_neg(cat, 6, "dapi-low", "env", "DATABRICKS_TOKEN=dapi" + "0" * 32 + "\n")
    add_neg(cat, 7, "header-basic-doc", "md", "Send an `Authorization: Bearer` header for authenticated endpoints.\n")
    add_neg(cat, 8, "short-bearer", "http", "Authorization: Bearer short\n")
    add_neg(cat, 9, "cookie-name", "ts", 'const cookieName = "session_id";\n')
    add_neg(cat, 10, "oauth-scope", "json", '{"scope":"read:user write:repo","token_type":"bearer"}\n')
    add_neg(cat, 11, "jwt-doc", "md", "JWT format is header.payload.signature encoded in Base64URL.\n")
    add_neg(cat, 12, "bearer-example", "http", "Authorization: Bearer your_access_token_example_123456\n")

    # ------------------------------------------------------------------
    # 8. Database & Generic (14 pos + 14 neg)
    # ------------------------------------------------------------------
    cat = "Database & Generic"
    add_pos(cat, 1, "database-connection-url", "env", f"DATABASE_URL=postgres://ops:{rng.pick(ALNUM, 16)}@10.24.8.15:5432/prod\n")
    add_pos(cat, 2, "database-connection-url", "env", f"MYSQL_URL=mysql://admin:{rng.pick(ALNUM, 16)}@db.prod.internal:3306/orders\n")
    add_pos(cat, 3, "database-connection-url", "yaml", f"mongo: mongodb+srv://svc:{rng.pick(ALNUM, 18)}@cluster0.prod.mongodb.net/app\n")
    add_pos(cat, 4, "database-connection-url", "env", f"REDIS_URL=rediss://default:{rng.pick(ALNUM, 20)}@redis.prod.internal:6380/0\n")
    add_pos(cat, 5, "database-connection-url", "py", f'DSN = "postgresql://writer:{rng.pick(ALNUM, 16)}@pg.acme.internal/billing"\n')
    for idx in range(6, 11):
        add_pos(cat, idx, "generic-api-key", "env", f'service_api_key = "{rng.pick(ALNUM, 32)}"\n')
    for idx in range(11, 15):
        add_pos(cat, idx, "generic-password", "yaml", f'db_password = "{rng.pick(ALNUM, 16)}!#9"\n')

    add_neg(cat, 1, "db-no-pass", "env", "DATABASE_URL=postgres://localhost:5432/devdb\n")
    add_neg(cat, 2, "db-placeholder", "env", "DATABASE_URL=postgres://user:password@localhost:5432/mydb\n")
    add_neg(cat, 3, "db-env-ref", "yaml", "url: postgres://app:${DB_PASSWORD}@db:5432/app\n")
    add_neg(cat, 4, "generic-placeholder", "env", 'api_key = "your_api_key_here_placeholder"\n')
    add_neg(cat, 5, "generic-example", "env", 'api_key = "example_api_key_1234567890"\n')
    add_neg(cat, 6, "generic-low", "env", 'api_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n')
    add_neg(cat, 7, "pass-changeme", "env", 'db_password = "changeme_now"\n')
    add_neg(cat, 8, "pass-placeholder", "env", 'password = "YOUR_PASSWORD_HERE"\n')
    add_neg(cat, 9, "pass-env", "py", 'password = os.environ["DB_PASSWORD"]\n')
    add_neg(cat, 10, "pass-empty", "yaml", 'password: ""\n')
    add_neg(cat, 11, "pass-bool", "yaml", "require_password: true\n")
    add_neg(cat, 12, "http-public", "txt", "https://docs.moonbitlang.com/en/latest/index.html\n")
    add_neg(cat, 13, "redis-nopass", "env", "REDIS_URL=redis://127.0.0.1:6379/0\n")
    add_neg(cat, 14, "param-def", "ts", "function connect(api_key: string, password: string) { return true; }\n")

    # ------------------------------------------------------------------
    # 9. Encoded & Nested (12 pos + 12 neg)
    # ------------------------------------------------------------------
    cat = "Encoded & Nested"
    raw_nested = [
        ("openai-api-key", "sk-" + "proj-" + rng.pick(ALNUM, 38)),
        ("github-pat", github_crc32_token("ghp" + "_", rng)),
        ("aws-access-key-id", "AK" + "IA" + rng.pick(UPPER_ALNUM, 16)),
        ("stripe-secret-key", "sk" + "_live_" + rng.pick(ALNUM, 24)),
        ("google-api-key", "AI" + "za" + rng.pick(ALNUM, 35)),
        ("huggingface-token", "hf" + "_" + rng.pick(ALNUM, 34)),
    ]
    for idx, (rule, sec) in enumerate(raw_nested, start=1):
        b64 = base64.b64encode(f"SECRET={sec}".encode("utf-8")).decode("ascii")
        add_pos(cat, idx, rule, "yaml", f"apiVersion: v1\nkind: Secret\ndata:\n  token: {b64}\n")
    for idx, (rule, sec) in enumerate(raw_nested[:3], start=7):
        b64u = base64.urlsafe_b64encode(sec.encode("utf-8")).decode("ascii").rstrip("=")
        add_pos(cat, idx, rule, "json", json.dumps({"encoded_credential": b64u}))
    for idx, (rule, sec) in enumerate(raw_nested[:3], start=10):
        ue = urllib.parse.quote(f"token={sec}", safe="")
        add_pos(cat, idx, rule, "log", f"GET /callback?payload={ue}&ok=1 HTTP/1.1\n")

    clean_b64_payloads = [
        "Hello World! This is a completely benign configuration notice.",
        json.dumps({"service": "catalog", "replicas": 3, "region": "ap-east-1"}),
        "MoonBit WebAssembly GC builds fast, compact modules for browsers.",
        "2026-12-11 INFO healthcheck passed latency=1.4ms status=200",
        "SELECT id, name, created_at FROM public.articles LIMIT 50;",
        "Welcome to the documentation portal for developers.",
    ]
    for idx, txt in enumerate(clean_b64_payloads, start=1):
        b64 = base64.b64encode(txt.encode("utf-8")).decode("ascii")
        add_neg(cat, idx, "clean-b64", "yaml", f"payload: {b64}\n")
    for idx in range(7, 13):
        ue = urllib.parse.quote(f"query=moonbit release notes item {idx}&page={idx}", safe="")
        add_neg(cat, idx, "clean-url", "log", f"GET /search?q={ue} HTTP/1.1\n")

    # ------------------------------------------------------------------
    # 10. Real-World Code Noise (8 pos + 12 neg)
    # ------------------------------------------------------------------
    cat = "Real-World Code Noise"
    add_pos(cat, 1, "openai-api-key", "log", f"2026-12-11T00:15:22Z ERROR worker=4 🚀 failed request key={'sk-' + 'proj-' + rng.pick(ALNUM, 38)} retry=3\n")
    add_pos(cat, 2, "github-pat", "yaml", f"steps:\n  - run: curl -H 'X-Token: {github_crc32_token('ghp' + '_', rng)}' https://api.github.com/user\n")
    add_pos(cat, 3, "aws-access-key-id", "json", json.dumps({"event": "deploy", "meta": {"ak": "AK" + "IA" + rng.pick(UPPER_ALNUM, 16)}}))
    add_pos(cat, 4, "database-connection-url", "yaml", f"services:\n  api:\n    environment:\n      - DATABASE_URL=postgres://worker:{rng.pick(ALNUM, 18)}@10.0.1.9:5432/main\n")
    add_pos(cat, 5, "slack-token", "log", f"notify failed token={'xox' + 'b-' + rng.pick('123456789', 11) + '-' + rng.pick('123456789', 12) + '-' + rng.pick(ALNUM, 24)}\n")
    add_pos(cat, 6, "stripe-secret-key", "ts", f'const headers = {{ "X-Stripe": "{"sk" + "_live_" + rng.pick(ALNUM, 24)}" }};\n')
    add_pos(cat, 7, "gitlab-pat", "sh", f"git clone https://oauth2:{'glpat' + '-' + rng.pick(ALNUM, 22)}@gitlab.example.invalid/repo.git\n")
    add_pos(cat, 8, "sendgrid-api-key", "py", f'mailer_cfg = {{"provider": "sendgrid", "key": "{"SG" + "." + rng.pick(ALNUM, 22) + "." + rng.pick(ALNUM, 43)}"}}\n')

    add_neg(cat, 1, "sha256sums", "txt", "\n".join(f"{rng.pick(HEX_CHARS, 64)}  release-{i}.tar.gz" for i in range(6)) + "\n")
    add_neg(cat, 2, "uuid-list", "json", json.dumps({"ids": ["550e8400-e29b-41d4-a716-446655440000", "6ba7b810-9dad-11d1-80b4-00c04fd430c8"]}))
    add_neg(cat, 3, "pkg-lock", "json", '{"integrity":"sha512-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=","resolved":"https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"}\n')
    add_neg(cat, 4, "moonbit-src", "mbt", 'pub fn add(a : Int32, b : Int32) -> Int32 {\n  a + b\n}\n')
    add_neg(cat, 5, "go-src", "go", 'package main\nimport "fmt"\nfunc main() { fmt.Println("healthy") }\n')
    add_neg(cat, 6, "rust-src", "rs", 'pub fn hash_len(s: &str) -> usize { s.len() }\n')
    add_neg(cat, 7, "css-vars", "css", ":root { --bg: #0f172a; --fg: #e2e8f0; --accent: #38bdf8; }\n")
    add_neg(cat, 8, "svg-icon", "svg", '<svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5z"/></svg>\n')
    add_neg(cat, 9, "git-log", "txt", "commit 7aae0c8d9f12a34b56c78d90e1f2a3b4c5d6e7f8\nAuthor: Dev <dev@example.invalid>\nDate: Thu Dec 10 2026\n")
    add_neg(cat, 10, "k8s-deploy", "yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 2\n")
    add_neg(cat, 11, "nginx-log", "log", '127.0.0.1 - - [11/Dec/2026:00:10:00 +0800] "GET /healthz HTTP/1.1" 200 2\n')
    add_neg(cat, 12, "markdown", "md", "# Changelog\n- Upgraded Aho-Corasick DFA\n- Added StreamRestorer\n")

    return cases


def find_moonleak_cli(repo_root: Path) -> list[str]:
    for rel in [
        "_build/native/release/build/cmd/cli/cli.exe",
        "_build/native/release/build/cmd/cli/cli",
        "_build/native/debug/build/cmd/cli/cli.exe",
        "_build/native/debug/build/cmd/cli/cli",
    ]:
        cand = repo_root / rel
        if cand.exists():
            return [str(cand)]
    return ["moon", "run", "cmd/cli", "--"]


def main() -> int:
    parser = argparse.ArgumentParser(description="MoonLeak 240-sample parity benchmark")
    parser.add_argument("--rules", default=None, help="Optional custom Gitleaks TOML rules path")
    parser.add_argument("--gitleaks-bin", default=None, help="Run official gitleaks binary instead of MoonLeak for side-by-side comparison")
    parser.add_argument("--json-out", default=None, help="Optional path to write JSON metrics")
    parser.add_argument("--min-recall", type=float, default=95.0, help="Minimum recall threshold (%)")
    parser.add_argument("--max-fpr", type=float, default=3.0, help="Maximum false-positive rate threshold (%)")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[2]
    cli_cmd = find_moonleak_cli(repo_root)
    cases = build_cases()
    pos_total = sum(1 for c in cases if c.expected_positive)
    neg_total = sum(1 for c in cases if not c.expected_positive)

    tmp_dir = Path(tempfile.mkdtemp(prefix="moonleak_parity_"))
    try:
        by_filename: dict[str, FixtureCase] = {}
        for c in cases:
            p = tmp_dir / c.filename
            p.write_text(c.content, encoding="utf-8")
            by_filename[c.filename] = c

        hits_by_file: dict[str, list[dict]] = {}
        if args.gitleaks_bin:
            gl_report = tmp_dir / "_gitleaks_report.json"
            cmd = [
                args.gitleaks_bin,
                "dir",
                str(tmp_dir),
                "--no-banner",
                "--exit-code",
                "0",
                "--report-format",
                "json",
                "--report-path",
                str(gl_report),
            ]
            if args.rules:
                cmd += ["--config", args.rules]
            t0 = time.perf_counter()
            proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, encoding="utf-8")
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if proc.returncode != 0:
                print(f"ERROR: gitleaks exited with {proc.returncode}\n{proc.stdout}\n{proc.stderr}", file=sys.stderr)
                return 2
            raw_gl = json.loads(gl_report.read_text(encoding="utf-8")) if gl_report.exists() else []
            for item in raw_gl or []:
                fname = os.path.basename(item.get("File", ""))
                hits_by_file.setdefault(fname, []).append({"rule_id": item.get("RuleID", "?")})
            ruleset_label = f"gitleaks native ({args.rules or 'built-in 222 rules'})"
        else:
            cmd = cli_cmd + ["scan", str(tmp_dir), "--format", "json", "--no-color"]
            if args.rules:
                cmd += ["--rules", args.rules]

            t0 = time.perf_counter()
            proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, encoding="utf-8")
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if proc.returncode != 0:
                print(f"ERROR: scanner exited with {proc.returncode}\n{proc.stdout}\n{proc.stderr}", file=sys.stderr)
                return 2

            report = json.loads(proc.stdout)
            for item in report.get("findings", []):
                fname = os.path.basename(item.get("file", ""))
                hits_by_file.setdefault(fname, []).append(item)
            ruleset_label = args.rules if args.rules else "built-in (40 credential rules)"

        cat_stats: dict[str, dict[str, int]] = {}
        misses: list[FixtureCase] = []
        false_positives: list[tuple[FixtureCase, list[dict]]] = []

        for c in cases:
            st = cat_stats.setdefault(c.category, {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
            found = hits_by_file.get(c.filename, [])
            if c.expected_positive:
                if found:
                    st["tp"] += 1
                else:
                    st["fn"] += 1
                    misses.append(c)
            else:
                if found:
                    st["fp"] += 1
                    false_positives.append((c, found))
                else:
                    st["tn"] += 1

        tp = sum(s["tp"] for s in cat_stats.values())
        fn = sum(s["fn"] for s in cat_stats.values())
        fp = sum(s["fp"] for s in cat_stats.values())
        tn = sum(s["tn"] for s in cat_stats.values())
        recall = (tp / pos_total * 100.0) if pos_total else 0.0
        fpr = (fp / neg_total * 100.0) if neg_total else 0.0
        precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

        print(f"MoonLeak Parity Suite — {len(cases)} fixtures ({pos_total} pos / {neg_total} hard neg)")
        print(f"Ruleset: {ruleset_label} | Scan wall time: {elapsed_ms:.1f} ms")
        print()
        print("| Category | Pos | Neg | TP | FN | FP | TN | Recall | FPR |")
        print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for cat_name, st in cat_stats.items():
            c_pos = st["tp"] + st["fn"]
            c_neg = st["fp"] + st["tn"]
            c_rec = (st["tp"] / c_pos * 100.0) if c_pos else 0.0
            c_fpr = (st["fp"] / c_neg * 100.0) if c_neg else 0.0
            print(
                f"| {cat_name} | {c_pos} | {c_neg} | {st['tp']} | {st['fn']} | {st['fp']} | {st['tn']} | {c_rec:.1f}% | {c_fpr:.1f}% |"
            )
        print(
            f"| **TOTAL** | **{pos_total}** | **{neg_total}** | **{tp}** | **{fn}** | **{fp}** | **{tn}** | **{recall:.2f}%** | **{fpr:.2f}%** |"
        )
        print()
        print(f"Precision: {precision:.2f}% | Recall: {recall:.2f}% | FPR: {fpr:.2f}% | F1: {f1:.2f}%")

        if misses:
            print("\nMissed positives (FN):")
            for m in misses:
                print(f"  - {m.case_id} (expected={m.expected_rule}, file={m.filename})")
        if false_positives:
            print("\nFalse positives (FP):")
            for c, items in false_positives:
                rids = ", ".join(x.get("rule_id", "?") for x in items)
                print(f"  - {c.case_id} ({c.expected_rule}) hit [{rids}]")

        if args.json_out:
            out_path = Path(args.json_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(
                    {
                        "ruleset": ruleset_label,
                        "total_cases": len(cases),
                        "positives": pos_total,
                        "negatives": neg_total,
                        "tp": tp,
                        "fn": fn,
                        "fp": fp,
                        "tn": tn,
                        "recall_pct": round(recall, 2),
                        "fpr_pct": round(fpr, 2),
                        "precision_pct": round(precision, 2),
                        "f1_pct": round(f1, 2),
                        "elapsed_ms": round(elapsed_ms, 2),
                        "by_category": cat_stats,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

        if recall < args.min_recall or fpr > args.max_fpr:
            print(
                f"\nFAILED threshold: recall {recall:.2f}% (min {args.min_recall}%) or FPR {fpr:.2f}% (max {args.max_fpr}%)",
                file=sys.stderr,
            )
            return 1
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
