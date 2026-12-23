#!/usr/bin/env bash
# Fetch one token's rows from a published mirror over HTTP and verify the slot.
# Usage: fetch_view_slot.sh MIRROR_BASE_URL TOKEN
set -euo pipefail

BASE=${1:?usage: fetch_view_slot.sh MIRROR_BASE_URL TOKEN}
KEY=${2:?usage: fetch_view_slot.sh MIRROR_BASE_URL TOKEN}

DOMAIN='lbry-token/shards/1
'
BITS=16
MASK=$(( (1 << BITS) - 1 ))
WIDTH=$(awk -v b="$BITS" 'BEGIN { print length(2^b) }')

MANIFEST=$(curl -fsS "$BASE/trie/token-shards-manifest.json") || {
  echo "no manifest at $BASE/trie/token-shards-manifest.json" >&2
  exit 1
}

SLOT_HEX=$(printf '%s%s' "$DOMAIN" "$KEY" | sha256sum | cut -c1-4)
SLOT=$(( 0x$SLOT_HEX & MASK ))
URL=$BASE/trie/token-shards/$(printf '%0*d.jsonl' "$WIDTH" "$SLOT")

BODY=$(curl -fsS "$URL") || { echo "no rows carry this token" >&2; exit 1; }

COUNT=$(printf '%s\n' "$BODY" | head -n1 | jq -r .count)
WANT=$(printf '%s\n' "$BODY" | head -n1 | jq -r .sha256)
GOT=$(printf '%s\n' "$BODY" | tail -n +2 | sha256sum | cut -d' ' -f1)
if [ "$GOT" != "$WANT" ]; then
  echo "slot body checksum mismatch: want $WANT got $GOT" >&2
  exit 1
fi
echo "verified rows=$COUNT"
printf '%s\n' "$BODY" | tail -n +2 | jq -c --arg k "$KEY" 'select(.token == $k)'