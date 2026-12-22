#!/usr/bin/env python3
"""Search the token view with several words and keep only claims carrying all.

Usage: search_tokens.py DATA_DIR TOKEN [TOKEN ...]

Each word resolves to one slot file; a claim survives only if every word's rows
carry it. Results sort by height, newest first. The token view caps each token to
its newest entries, so a very common word can drop older claims from the result.

Two key forms exist in the index. Whole tags are stored lowercased and trimmed
with their punctuation intact, so "ak-47" matches a tag spelled exactly that.
Title words are maximal runs of letters and digits after lowercasing, so a title
phrase contributes one key per word and punctuation inside it never appears in a
title key. Query with the form you mean.

Python's str.lower is a full lowercase mapping, not Go's simple one; they differ
on a few characters whose lowercase expands (such as U+0130), which would hash to
a different slot. This script refuses such a word in the query.
"""

import hashlib
import json
import os
import sys

DOMAIN = "lbry-token/shards/1\n"
BITS = 16


def slot_for(key: str) -> int:
    digest = hashlib.sha256((DOMAIN + key).encode()).digest()
    return int.from_bytes(digest[:2], "big") & ((1 << BITS) - 1)


def rows_for(data_dir: str, token: str):
    width = len(str(1 << BITS))
    path = os.path.join(data_dir, "trie", "token-shards", f"{slot_for(token):0{width}d}.jsonl")
    if not os.path.exists(path):
        return []
    raw = open(path, "rb").read()
    head, _, body = raw.partition(b"\n")
    header = json.loads(head)
    if hashlib.sha256(body).hexdigest() != header["sha256"]:
        print(f"slot body checksum mismatch for token {token!r}", file=sys.stderr)
        sys.exit(1)
    out = []
    for line in body.splitlines():
        if not line:
            continue
        row = json.loads(line)
        if row["token"] == token:
            out.append(row)
    return out


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: search_tokens.py DATA_DIR TOKEN [TOKEN ...]", file=sys.stderr)
        return 2
    data_dir = sys.argv[1]
    words = sys.argv[2:]
    for w in words:
        if any(len(c.lower()) != 1 for c in w):
            print(
                f"word {w!r} contains a character whose lowercase mapping differs "
                "from Go's; it would hash to the wrong slot",
                file=sys.stderr,
            )
            return 1
    tokens = [w.strip().lower() for w in words]

    per_token = [rows_for(data_dir, t) for t in tokens]
    if not all(per_token):
        missing = [t for t, rows in zip(tokens, per_token) if not rows]
        print(f"no rows carry: {', '.join(missing)}", file=sys.stderr)
        return 1

    # A claim survives only where every token carries it; keep the newest height.
    sets = [{r["claim_id"] for r in rows} for rows in per_token]
    common = set.intersection(*sets)
    best = {}
    for rows in per_token:
        for row in rows:
            if row["claim_id"] not in common:
                continue
            cur = best.get(row["claim_id"])
            if cur is None or row["height"] > cur["height"]:
                best[row["claim_id"]] = {"claim_id": row["claim_id"], "height": row["height"], "name": row["name"]}

    for row in sorted(best.values(), key=lambda r: (-r["height"], r["claim_id"])):
        print(json.dumps(row, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())