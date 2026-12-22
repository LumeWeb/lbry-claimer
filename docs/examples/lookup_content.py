#!/usr/bin/env python3
"""Look one content hash up in a sharded content view.

Usage: lookup_content.py DATA_DIR CONTENT_HASH

Reads the view manifest, computes the slot from the pinned placement domain and
the key, verifies the slot body against its own header, then prints the rows
whose hash matches the key.
"""
import hashlib
import json
import os
import sys

DOMAIN = "lbry-content/shards/1\n"
BITS = 14


def slot_for(key: str) -> int:
    digest = hashlib.sha256((DOMAIN + key).encode()).digest()
    return int.from_bytes(digest[:2], "big") & ((1 << BITS) - 1)


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: lookup_content.py DATA_DIR CONTENT_HASH", file=sys.stderr)
        return 2
    data_dir, key = sys.argv[1], sys.argv[2]

    manifest_path = os.path.join(data_dir, "trie", "content-shards-manifest.json")
    with open(manifest_path) as fh:
        manifest = json.load(fh)
    print(
        "manifest format={} bound=({} {} {})".format(
            manifest["format"], manifest["height"], manifest["trie_height"], manifest["tip_hash"]
        )
    )

    slot = slot_for(key)
    width = len(str(1 << BITS))
    slot_path = os.path.join(data_dir, "trie", "content-shards", f"{slot:0{width}d}.jsonl")
    print(f"slot={slot} file={slot_path}")

    if not os.path.exists(slot_path):
        print("no rows carry this hash")
        return 0

    with open(slot_path, "rb") as fh:
        raw = fh.read()
    head, _, body = raw.partition(b"\n")
    header = json.loads(head)
    got = hashlib.sha256(body).hexdigest()
    if got != header["sha256"]:
        print(f"slot body checksum mismatch: want {header['sha256']} got {got}", file=sys.stderr)
        return 1
    print(f"verified rows={header['count']}")

    for line in body.splitlines():
        if not line:
            continue
        row = json.loads(line)
        if row["hash"] == key:
            print(json.dumps(row))
    return 0


if __name__ == "__main__":
    sys.exit(main())