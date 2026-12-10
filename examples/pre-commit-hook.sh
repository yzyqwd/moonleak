#!/usr/bin/env bash
# MoonLeak Git pre-commit hook: blocks staged commits containing hardcoded secrets.
#
# Install into any Git repository:
#   cp examples/pre-commit-hook.sh .git/hooks/pre-commit
#   chmod +x .git/hooks/pre-commit
#
# Optional: set MOONLEAK_BIN to your compiled release binary path for ~30ms hooks,
# or MOONLEAK_RULES to pass a custom Gitleaks-compatible TOML ruleset.
set -euo pipefail

DIFF_CONTENT="$(git diff --cached --no-color)"
if [ -z "$DIFF_CONTENT" ]; then
  exit 0
fi

EXTRA_ARGS=()
if [ -n "${MOONLEAK_RULES:-}" ]; then
  EXTRA_ARGS+=(--rules "$MOONLEAK_RULES")
fi
if [ "${MOONLEAK_STRICT_VERIFY:-0}" = "1" ]; then
  EXTRA_ARGS+=(--strict-verify)
fi

if [ -n "${MOONLEAK_BIN:-}" ] && [ -x "$MOONLEAK_BIN" ]; then
  CMD=("$MOONLEAK_BIN")
elif command -v moonleak >/dev/null 2>&1; then
  CMD=(moonleak)
elif [ -x "./_build/native/release/build/cmd/cli/cli" ]; then
  CMD=("./_build/native/release/build/cmd/cli/cli")
else
  CMD=(moon run cmd/cli --)
fi

printf '%s' "$DIFF_CONTENT" | "${CMD[@]}" diff - --fail-on-leak "${EXTRA_ARGS[@]}"
