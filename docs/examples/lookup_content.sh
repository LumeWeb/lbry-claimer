#!/usr/bin/env bash
# Look one content hash up in the sharded content view.
# Usage: lookup_content.sh DATA_DIR CONTENT_HASH
# Needs sha256sum and jq. JSON fields come from jq; the checksum covers the body
# bytes after the first newline, exactly as the writer hashed them.
set -euo pipefail

DATA_DIR=${1:?usage: lookup_content.sh DATA_DIR CONTENT_HASH}
KEY=${2:?usage: lookup_content.sh DATA_DIR CONTENT_HASH}

DOMAIN='lbry-content/shards/1
'
BITS=14
MASK=$(( (1 << BITS) - 1 ))
WIDTH=$(awk -v b="$BITS" 'BEGIN { print length(2^b) }')

MANIFEST="$DATA_DIR/trie/content-shards-manifest.json"
[ -f "$MANIFEST" ] || { echo "no manifest at $MANIFEST" >&2; exit 1; }

FMT=$(jq -r .format "$MANIFEST")
BOUND=$(jq -r '"(\(.height) \(.trie_height) \(.tip_hash))"' "$MANIFEST")
echo "manifest format=$FMT bound=$BOUND"

SLOT_HEX=$(printf '%s%s' "$DOMAIN" "$KEY" | sha256sum | cut -c1-4)
SLOT=$(( 0x$SLOT_HEX & MASK ))
FILE=$(printf '%s/trie/content-shards/%0*d.jsonl' "$DATA_DIR" "$WIDTH" "$SLOT")
echo "slot=$SLOT file=$FILE"

if [ ! -f "$FILE" ]; then
  echo "no rows carry this hash"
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
tail -n +2 "$FILE" | jq -c --arg k "$KEY" 'select(.hash == $k)'