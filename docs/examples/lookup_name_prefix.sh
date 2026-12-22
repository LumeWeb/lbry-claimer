#!/usr/bin/env bash
# Browse names by prefix through the name directory. The directory has no hash
# slots: rows sit in fixed-size chunks in global lowercase order, and the
# manifest lists the first name of every chunk as a boundary. jq computes which
# chunks a prefix spans; bash reads them and checks each against its header.
# Usage: lookup_name_prefix.sh DATA_DIR PREFIX
set -euo pipefail

DATA_DIR=${1:?usage: lookup_name_prefix.sh DATA_DIR PREFIX}
PREFIX=${2:?usage: lookup_name_prefix.sh DATA_DIR PREFIX}
LOW=$(printf '%s' "$PREFIX" | tr '[:upper:]' '[:lower:]')

MANIFEST="$DATA_DIR/trie/name-shards-manifest.json"
[ -f "$MANIFEST" ] || { echo "no manifest at $MANIFEST" >&2; exit 1; }

# Shell tools fold case ASCII-only, while the directory sorts by Go strings.ToLower.
# A non-ASCII prefix would be placed against boundaries in the wrong order, so
# this variant refuses it and points at the Unicode-aware Python example.
if printf '%s' "$PREFIX" | LC_ALL=C grep -q '[^ -~]'; then
  echo "prefix contains non-ASCII characters; use lookup_name_prefix.py instead" >&2
  exit 1
fi

CHUNKS=$(jq -r .chunks "$MANIFEST")
# The walk opens at the last boundary at or below the query and continues while
# each later boundary still carries the prefix. jq does the lowercase compare,
# so shell collation never enters it.
mapfile -t CHUNK_IDS < <(jq -r --arg q "$LOW" '
  [.boundaries | to_entries[] | select((.value | ascii_downcase) <= $q) | .key] as $opens
  | ($opens | max // 0) as $start
  | [range($start; (.boundaries | length)) as $c
     | select($c == $start or ((.boundaries[$c] | ascii_downcase) | startswith($q)))
     | $c]
  | .[]' "$MANIFEST")

echo "chunks=$CHUNKS walk=(${CHUNK_IDS[*]:-none}) prefix=$LOW"
for c in "${CHUNK_IDS[@]}"; do
  FILE=$(printf '%s/trie/name-shards/%06d.jsonl' "$DATA_DIR" "$c")
  [ -f "$FILE" ] || { echo "chunk $c missing" >&2; exit 1; }
  WANT=$(head -n1 "$FILE" | jq -r .sha256)
  GOT=$(tail -n +2 "$FILE" | sha256sum | cut -d' ' -f1)
  if [ "$GOT" != "$WANT" ]; then
    echo "chunk $c checksum mismatch: want $WANT got $GOT" >&2
    exit 1
  fi
  tail -n +2 "$FILE" | jq -c --arg q "$LOW" 'select(.name | ascii_downcase | startswith($q))'
done