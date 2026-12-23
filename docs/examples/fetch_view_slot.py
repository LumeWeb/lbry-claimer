#!/usr/bin/env python3
"""Fetch one token's rows from a published mirror over HTTP.

Usage: fetch_view_slot.py MIRROR_BASE_URL TOKEN

Reads the token manifest over HTTP, computes the slot from the pinned placement
domain and the key, fetches the slot file, verifies its body against the header
checksum, then prints the rows whose token matches the key.
"""
import hashlib
import json
import sys
import urllib.request

DOMAIN = "lbry-token/shards/1\n"
BITS = 16


def slot_for(key: str) -> int:
    digest = hashlib.sha256((DOMAIN + key).encode()).digest()
    return int.from_bytes(digest[:2], "big") & ((1 << BITS) - 1)


def get(url: str):
    try:
        with urllib.request.urlopen(url) as resp:
            return resp.read()
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return None
        raise


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: fetch_view_slot.py MIRROR_BASE_URL TOKEN", file=sys.stderr)
        return 2
    base, key = sys.argv[1].rstrip("/"), sys.argv[2]

    manifest = get(f"{base}/trie/token-shards-manifest.json")
    if manifest is None:
        print(f"no manifest at {base}/trie/token-shards-manifest.json", file=sys.stderr)
        return 1

    slot = slot_for(key)
    width = len(str(1 << BITS))
    body = get(f"{base}/trie/token-shards/{slot:0{width}d}.jsonl")
    if body is None:
        print("no rows carry this token", file=sys.stderr)
        return 1

    head, _, rest = body.partition(b"\n")
    header = json.loads(head)
    got = hashlib.sha256(rest).hexdigest()
    if got != header["sha256"]:
        print(f"slot body checksum mismatch: want {header['sha256']} got {got}", file=sys.stderr)
        return 1

    rows = [json.loads(line) for line in rest.splitlines() if line]
    print(f"verified rows={header['count']}")
    for row in rows:
        if row["token"] == key:
            print(json.dumps(row, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())