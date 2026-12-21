#!/usr/bin/env bash
# Resolve one stored locator through the sharded uri view. The url is compared as
# a whole string: no scheme parsing, no case folding, no normalization.
# Usage: lookup_uri.sh DATA_DIR URI
set -euo pipefail

DATA_DIR=${1:?usage: lookup_uri.sh DATA_DIR URI}
KEY=${2:?usage: lookup_uri.sh DATA_DIR URI}

DOMAIN='lbry-uri/shards/1
'
BITS=14
MASK=$(( (1 << BITS) - 1 ))
WIDTH=$(awk -v b="$BITS" 'BEGIN { print length(2^b) }')

MANIFEST="$DATA_DIR/trie/uri-shards-manifest.json"
[ -f "$MANIFEST" ] || { echo "no manifest at $MANIFEST" >&2; exit 1; }

SLOT_HEX=$(printf '%s%s' "$DOMAIN" "$KEY" | sha256sum | cut -c1-4)
SLOT=$(( 0x$SLOT_HEX & MASK ))
FILE=$(printf '%s/trie/uri-shards/%0*d.jsonl' "$DATA_DIR" "$WIDTH" "$SLOT")
echo "slot=$SLOT file=$FILE"

if [ ! -f "$FILE" ]; then
  echo "no rows carry this uri; try another textual form of the locator"
  exit 0
fi

COUNT=$(head -n1 "$FILE" | jq -r .count)
WANT=$(head -n1 "$FILE" | jq -r .sha256)
GOT=$(tail -n +2 "$FILE" | sha256sum | cut -d' ' -f1)
if [ "$GOT" != "$WANT" ]; then
  echo "slot body checksum mismatch: want $WANT got $GOT" >&2
  exit 1
fi
echo "verified rows=$COUNT"
tail -n +2 "$FILE" | jq -c --arg k "$KEY" 'select(.uri == $k)'