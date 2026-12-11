#!/usr/bin/env bash
# Browser replacement for `gfct auth login` (BROWSER env var): follows the mock identity
# provider login flow through to gfct's local callback listener.
#
# Usage (by gfct): fake-browser.sh <authorization URL>
#   FAKE_BROWSER_USER: identity to log in (alice, bob, etienne), passed as login_hint
#   FAKE_BROWSER_CA  : mock provider CA certificate (PEM file)
set -euo pipefail

url="${1:?usage: fake-browser.sh <url>}"
: "${FAKE_BROWSER_USER:?FAKE_BROWSER_USER missing}"
: "${FAKE_BROWSER_CA:?FAKE_BROWSER_CA missing}"

curl -sS -L --cacert "$FAKE_BROWSER_CA" --max-redirs 5 -o /dev/null \
  "${url}&login_hint=${FAKE_BROWSER_USER}"
