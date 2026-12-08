#!/usr/bin/env bash
# Fail when the tracked tree names a deployment: a tailnet host, a private
# address or a real email. Deployment values belong in config files, which
# are not tracked (lesson L3). Examples use example.org / example.com and
# RFC 5737 documentation addresses.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
patterns='\.ts\.net|tailnet|\b100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+\b|\b192\.168\.[0-9]+\.[0-9]+\b|\b10\.[0-9]+\.[0-9]+\.[0-9]+\b|@gmail\.com'
# Extra patterns (real host names) may come from a private, untracked file.
extra="${ZULIP_SEAL_LEAK_PATTERNS:-$HOME/.config/zulip-seal/leak-patterns}"
if [ -r "$extra" ]; then
  while IFS= read -r p; do [ -n "$p" ] && patterns="$patterns|$p"; done < "$extra"
fi
hits=$(git ls-files -z | grep -zv '^scripts/check-no-leak.sh$' | xargs -0 grep -nIE "$patterns" -- 2>/dev/null || true)
if [ -n "$hits" ]; then
  echo "deployment values in the tracked tree:"
  echo "$hits"
  exit 1
fi
