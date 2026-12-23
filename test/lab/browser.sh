#!/bin/sh
# Plays a story about accounts in a real browser, on the three nodes of pages.sh:
# one person gets into a second organization, and out again. Each step looks at
# the pages, and at what the API answers to the same person. It needs Node.js, and
# downloads a browser if there is none yet.
#   browser.sh       starts the nodes, and removes them again
#   browser.sh here  uses nodes that are running already
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"; [ "${1:-}" = here ] || ./pages.sh down' EXIT
cp browser/* "$tmp/"
(cd "$tmp" && npm ci --no-audit --no-fund --ignore-scripts --loglevel=error && npx --no-install playwright-core install --only-shell chromium)
[ "${1:-}" = here ] || ./pages.sh up
node "$tmp/story.mjs"
