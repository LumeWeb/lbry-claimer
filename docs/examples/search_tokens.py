#!/usr/bin/env python3
"""Search the token view with several words and keep only claims carrying all.

Usage: search_tokens.py DATA_DIR TOKEN [TOKEN ...]

Each word resolves to one or more slot files; a claim survives the query only if
every word carries it. A word carries a claim when the claim's rows include the
word as typed (the tag form), or, when the word contains separators, every title
run of it. Results sort by height, newest first. The token view caps each token
to its newest entries, so a very common word can drop older claims from the result.

Two key forms exist in the index. Whole tags are stored lowercased and trimmed
with their punctuation intact, so "ak-47" matches a tag spelled exactly that.
Title words are maximal runs of letters and digits after lowercasing, so a title
phrase contributes one key per word and punctuation inside it never appears in a
title key. A separator-containing word is therefore tried both ways.

Python's str.lower is a full lowercase mapping, not Go's simple one; they differ
on a few characters whose lowercase expands (such as U+0130), which would hash to
a different slot. This script refuses such a word in the query.
"""

import hashlib
import json
import os
import sys
import unicodedata

DOMAIN = "lbry-token/shards/1\n"
BITS = 16


def slot_for(key: str) -> int:
    digest = hashlib.sha256((DOMAIN + key).encode()).digest()
    return int.from_bytes(digest[:2], "big") & ((1 << BITS) - 1)


def rows_for(data_dir: str, key: str):
    width = len(str(1 << BITS))
    path = os.path.join(data_dir, "trie", "token-shards", f"{slot_for(key):0{width}d}.jsonl")
    if not os.path.exists(path):
        return []
    raw = open(path, "rb").read()
    head, _, body = raw.partition(b"\n")
    header = json.loads(head)
    if hashlib.sha256(body).hexdigest() != header["sha256"]:
        print(f"slot body checksum mismatch for key {key!r}", file=sys.stderr)
        sys.exit(1)
    out = []
    for line in body.splitlines():
        if not line:
            continue
        row = json.loads(line)
        if row["token"] == key:
            out.append(row)
    return out


def title_runs(word: str):
    """Maximal runs of letters and Nd digits, mirroring the writer's tokenKeys."""
    runs, cur = [], ""
    for ch in word:
        cat = unicodedata.category(ch)
        if cat.startswith("L") or cat == "Nd":
            cur += ch
        elif cur:
            runs.append(cur)
            cur = ""
    if cur:
        runs.append(cur)
    return runs


def keep(hits: dict, row: dict) -> None:
    cid = row["claim_id"]
    cur = hits.get(cid)
    if cur is None or row["height"] > cur["height"]:
        hits[cid] = {"claim_id": cid, "height": row["height"], "name": row["name"]}


def word_hits(data_dir: str, word: str):
    base = word.strip().lower()
    hits = {}
    for row in rows_for(data_dir, base):
        keep(hits, row)
    if any(not (unicodedata.category(c).startswith("L") or unicodedata.category(c) == "Nd")
           for c in base):
        runs = title_runs(base)
        if len(runs) > 1:
            per_run = [rows_for(data_dir, run) for run in runs]
            ids = set.intersection(*[{r["claim_id"] for r in rows} for rows in per_run])
            for cid in ids:
                best = None
                for rows in per_run:
                    for row in rows:
                        if row["claim_id"] == cid and (best is None or row["height"] > best["height"]):
                            best = row
                keep(hits, best)
    return hits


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

    per_word = [word_hits(data_dir, w) for w in words]
    if not all(per_word):
        missing = [w for w, hits in zip(words, per_word) if not hits]
        print(f"no rows carry: {', '.join(missing)}", file=sys.stderr)
        return 1

    common = set.intersection(*[set(h) for h in per_word])
    best = {}
    for hits in per_word:
        for cid in common:
            keep(best, hits[cid])

    for row in sorted(best.values(), key=lambda r: (-r["height"], r["claim_id"])):
        print(json.dumps(row, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())