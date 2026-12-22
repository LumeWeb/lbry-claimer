#!/usr/bin/env python3
"""Browse names by prefix through the name directory, Unicode-aware.

Usage: lookup_name_prefix.py DATA_DIR PREFIX

The directory has no hash slots: rows sit in fixed-size chunks in global
lowercase order (Go strings.ToLower), and the manifest lists the first name of
every chunk as a boundary. str.lower reproduces that order for non-ASCII names,
which shell tools cannot do; the bash variant refuses non-ASCII prefixes.

Python's str.lower is a full lowercase mapping, not Go's simple one. They agree
on every character except a few whose lowercase expands to two code points
(such as U+0130). This script refuses a prefix containing such a character;
boundaries containing one could still be ordered differently from the writer's,
which the daemon's own LookupNames does not suffer.
"""

import hashlib
import json
import os
import sys
from bisect import bisect_right


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: lookup_name_prefix.py DATA_DIR PREFIX", file=sys.stderr)
        return 2
    data_dir, prefix = sys.argv[1], sys.argv[2]
    if any(len(c.lower()) != 1 for c in prefix):
        print(
            "prefix contains a character whose lowercase mapping differs from "
            "Go's; use the daemon's LookupNames instead",
            file=sys.stderr,
        )
        return 1
    low = prefix.lower()

    manifest_path = os.path.join(data_dir, "trie", "name-shards-manifest.json")
    if not os.path.exists(manifest_path):
        print(f"no manifest at {manifest_path}", file=sys.stderr)
        return 1
    manifest = json.load(open(manifest_path))
    boundaries = [b.lower() for b in manifest["boundaries"]]
    chunks = manifest["chunks"]

    # Open at the last boundary at or below the query, then continue while each
    # later boundary still carries the prefix. An empty directory has no chunks
    # to walk and reads as no rows, not as a missing file.
    start = max(bisect_right(boundaries, low) - 1, 0)
    if start >= len(boundaries):
        print(f"chunks={chunks} walk=[] prefix={low}")
        return 0
    walk = [start]
    c = start + 1
    while c < chunks and boundaries[c].startswith(low):
        walk.append(c)
        c += 1

    print(f"chunks={chunks} walk={walk} prefix={low}")
    for c in walk:
        path = os.path.join(data_dir, "trie", "name-shards", f"{c:06d}.jsonl")
        if not os.path.exists(path):
            print(f"chunk {c} missing", file=sys.stderr)
            return 1
        raw = open(path, "rb").read()
        head, _, body = raw.partition(b"\n")
        header = json.loads(head)
        if hashlib.sha256(body).hexdigest() != header["sha256"]:
            print(f"chunk {c} checksum mismatch", file=sys.stderr)
            return 1
        for line in body.splitlines():
            if not line:
                continue
            row = json.loads(line)
            if row["name"].lower().startswith(low):
                print(json.dumps(row, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())