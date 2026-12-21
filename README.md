# lbry-claimer

`lbry-claimer` streams raw LBRY blocks, extracts the claim events, and writes them to
disk as ranges that verify against the block headers.

The point is to build the index without keeping the chain. Every block is
fetched, used, and dropped; nothing holds the full chain in memory or on disk.
One loop does the work: fetch a range of blocks, parse the headers and claim
outputs, resolve claim spends inside the range, write a deterministic artifact,
then read that artifact back and check it against the headers.

This is an experiment. It has no releases, and the on-disk format is not settled.

## Build and run

    go build -o lbry-claimer ./cmd/lbry-claimer
    ./lbry-claimer

The daemon starts at genesis, follows the tip, writes one range at a time, and stops
cleanly on SIGINT or SIGTERM.

`daemon` is the only subcommand and the default: with no subcommand, bare flags
still start it. Shared flags work before or after it.

To try it without the network, point the source at the bundled fixture:

```yaml
source:
  type: fixture
  dir: internal/source/testdata/blocks
scan:
  data_dir: /tmp/fxout
  depth: 11
  start: 145000
```

    ./lbry-claimer --config /tmp/fx.yaml

The daemon writes the fixture window as one range — 11 headers, 15 events, and
transaction IDs for the two blocks that carry them — verifies it, exports the
query views, then idles at the fixture's tip. Stop it with Ctrl-C.

## Configuration

Layering is defaults, then an optional YAML file, then environment overrides.
Unknown keys are rejected.

| key | default | meaning |
|---|---|---|
| `source.type` | `mempool` | `mempool` or `fixture` |
| `source.base_url` | `https://mempool.lbry.org` | LBRY explorer endpoint |
| `source.dir` | — | fixture directory, required when the type is `fixture` |
| `source.retries` | 4 | retries per request |
| `scan.start` | unset | height to begin from. Unset begins at genesis on a cold run and resumes above the last verified range on a warm one |
| `scan.depth` | 100 | blocks in one range directory |
| `scan.poll` | 30 | seconds between ranges |
| `scan.data_dir` | `data` | where the ranges live |
| `scan.verify` | true | re-read and check each range the daemon writes |
| `scan.floor` | unset | height the ranges on disk must begin at; checked when the daemon starts |

Environment overrides use the `LBRY_CLAIMER_` prefix, with `__` for nesting:

    LBRY_CLAIMER_LOGGING__LEVEL=debug LBRY_CLAIMER_SCAN__DEPTH=500 ./lbry-claimer

## What a range holds

Each range is a directory named `%08d-%08d` under `scan.data_dir`, holding four
files. The daemon writes every range through `scan.RangeDir`, because the
startup chain check reads the heights back out of the directory name.

- `headers.bin` — one 112-byte header per block, concatenated in height order
  with no separators. Position *i* is height `from + i`, so no height is stored.
  Every field the parser needs is recoverable from those bytes.
- `events.jsonl` — one claim or spend event per line, in block order.
- `txids.jsonl` — the transaction IDs of every block that carries claim events,
  in block order, coinbase included. A block without events gets no record. The
  list is a verification artifact, not a transaction index: nothing looks
  transactions up by ID.
- `values.bin` — the raw claim value of every valued event, in event order: a
  four-byte little-endian length followed by the value bytes. There is no offset
  index; positions recompute from the lengths. A range written before values
  existed carries no such file and no value fields in its manifest.
- `manifest.json` — format, range, previous block hash, tip hash, counts, header
  root, event root, tx-id root, and the value count and value root when the
  range carries values. Written last, after the data files.

Four roots commit to the content. The header root is SHA-256 over a domain
separator and the raw header bytes. The event root is SHA-256 over a domain
separator and the exact event lines, newline included. The tx-id root is
SHA-256 over a domain separator and the exact transaction-ID lines. The value
root is SHA-256 over a domain separator and the exact value-record bytes. The
domain separators differ, so no root can be mistaken for another.

`prev_hash` is the hash of the block before the range, taken from the first
header. It is what links one range to the next without parsing every header
file.

## What the index holds

The daemon exports query views under `scan.data_dir/index`, rebuilt from every
verified event after each range. The event log stays the source of truth; the
views are derived and carry no new information.

- `name.jsonl` — every event that carries a name, ordered by name, then height,
  then transaction ID.
- `claim_id.jsonl` — every event that carries a claim ID, ordered by claim ID,
  then height, then transaction ID.
- `tx.jsonl` — every event, ordered by transaction ID, then output, then height.
- `manifest.json` — format, coverage, event count, and one entry per view with
  its file, row count, and root. Written last, after the view files.

Each view root is SHA-256 over a domain separator and the exact view lines.
The separators differ, so one view root can never be mistaken for another. The
index directory is named `index`, which does not parse as a range, so the range
walk skips it.

The whole index is rewritten after each range. Incremental updates are not
built.

## What the trie holds

The daemon feeds lbcd's claim trie as it scans, keeping the state needed to
resolve which claim wins a name. Its data lives under `scan.data_dir/trie`,
beside the ranges and the index, with a resume checkpoint inside. The directory
does not parse as a range, so the range walk skips it.

The trie is committed only after a range and its index are durable, and the
checkpoint records the chain height and tip hash of the last verified range. A
restart trusts state only when both match what is on disk. Missing or mismatched
state is rebuilt by re-fetching every block of the verified coverage; a trie
left ahead of its checkpoint by a crash is rewound with lbcd's `ResetHeight`.

Beside the checkpoint the daemon writes the winner view: one row per name whose
best claim is active, with display-order identifiers matching the event rows.
It is rewritten after each range's checkpoint and bound to the same height and
tip hash; a stale or missing file is rebuilt from verified coverage rather than
failing.

A sharded copy of the winner view sits beside it for readers: one file per
occupied hash slot, with a manifest bound to the same checkpoint state. A
reader resolves a name to its slot and fetches that one file instead of the
whole view, checking each slot's checksum before trusting its rows.

Beside it the daemon writes the entity view: one row per name, with the claims
under that name grouped by claim id so independent claims from different users
stay separate records. Each group carries the claim's own events and a winner
flag marking the claim that currently wins the name. It follows the same
rewrite cadence and bindings; stale or missing files are rebuilt from verified
coverage.

A sharded copy of the entity view sits beside it as well: one file per occupied
hash slot, with a manifest bound to the same checkpoint state. The entity view
holds more data than the winner view, so it spreads over more slots and keeps
each slot about as small as a winner slot. A reader resolves a name to its slot
and fetches that one file to get every record under the name, checking the
slot's checksum before trusting its rows.

Beside it the daemon writes the content view: pointer rows mapping a content
hash to the claim that declares it, carrying the source kind, the hash, the
name, and the claim ID; it never copies the record. The pointers derive from
each range's raw claim values: an update repeating its original content adds no
second pointer, supports declare nothing, and a value that decodes malformed is
skipped rather than wedging the write. It follows the same rewrite cadence and
bindings; stale or missing files are rebuilt from verified coverage, and a range
written before values existed contributes no pointers until rescanned.

A sharded copy of the content view sits beside it as well: one file per occupied
hash slot, with a manifest bound to the same checkpoint state. Slots key on the
hash alone, so a reader resolves a content hash to its slot and fetches that one
file to learn which claims declare it, checking the slot's checksum before
trusting its rows.

Beside it the daemon writes the token view: pointer rows mapping an indexed word
or tag to the claims that carry it. Titles contribute their word tokens and tags
contribute whole tags, lowercased and trimmed; a claim updating with unchanged
wording adds no second row, and each token keeps only its newest entries so one
lookup stays small. It follows the same rewrite cadence and bindings; stale or
missing files are rebuilt from verified coverage.

A sharded copy of the token view sits beside it as well: one file per occupied
hash slot, with a manifest bound to the same checkpoint state. Slots key on the
token alone, so a reader resolves a word to its slot and fetches that one file to
find every claim carrying it, checking the slot's checksum before trusting its
rows.

Beside it the daemon writes the channel view: pointer rows mapping a signing
channel's claim ID to the items it published. The link is cryptographic rather
than a value field: a signed envelope names the signing channel, and a row is
kept only when the item's signature verifies against one of the keys that
channel had published by the time the item arrived, gathered from certificate
claims inside the verified coverage. A channel that later updates its
certificate keeps both sets of rows under the same id. Items whose
channel key is not yet in coverage, items with no usable sign outpoint, and
items whose signature fails are left out; each range logs how many of each it
saw. Rows fold to one entry per item at its newest height. It follows the same
rewrite cadence and bindings; stale or missing files are rebuilt from verified
coverage.

A sharded copy of the channel view sits beside it as well: one file per occupied
hash slot, with a manifest bound to the same checkpoint state. A reader resolves
a channel claim ID to its slot and fetches that one file to list everything that
channel published, checking the slot's checksum before trusting its rows.

Beside it the daemon writes the name directory: one row per claim under its
name, so a reader can browse and autocomplete names without scanning the event
log. Rows fold to one entry per name and claim ID at its newest height. Sort
order is by lowercased name first, then the exact name, claim ID, and height,
so every casing of a name sits in one run and prefix queries stay contiguous;
rows keep the name's exact casing. Unlike the sharded views, the directory has
no hash slots: it lays rows out in chunks of a fixed byte size in global sort
order, and its manifest records the chunk size, the chunk count, and the first
name of every chunk as boundaries. A reader locates the chunks a prefix spans
from the manifest alone and fetches only those, checking each chunk's checksum
before trusting its rows; a missing or tampered chunk fails loudly rather than
silently truncating the listing.

Beside it the daemon writes the uri view: one row per claim that carries a
source url, so a reader can resolve whatever locator a client stored there
straight to the claim that carries it. The url is stored exactly as decoded,
with no scheme parsing, no case folding, and no normalization, and lookups compare
whole strings, so two textual forms of one locator are two rows; a reader holding
a variant re-encodes and tries that form. Rows live in hash slots like the other
sharded views, each slot checked against its own checksum before its rows are
trusted. No claim in any era measured so far carries a source url, so the view
starts empty until clients begin writing one.

Winners are only as complete as the coverage below them: an archive that starts
above genesis has a trie that starts at its floor, like its event log.

## Reading the archive as a client

The sections above describe what the producer writes. A client that holds a copy of
the archive and wants one answer from it starts elsewhere: `docs/archive.md` covers
the derived views a reader queries, the slot placement algorithm behind them, the
name directory's chunk walk, and worked lookups in bash, Python, and ES6
JavaScript. The runnable examples live in `docs/examples/` and were run against
real fixture output before they were written down.

## What verification checks

The daemon verifies every range as it writes it, and at startup it re-checks
every range already on disk. A range is checked against itself:

- the header count, header root, and tip hash match the manifest;
- every header parses, links to its predecessor, passes proof of work, and
  clears difficulty where the range holds two predecessors;
- the manifest's `prev_hash` matches the first header, so a manifest cannot
  claim a predecessor its headers do not have;
- event heights fall inside the range and never decrease, and the event root
  matches;
- the transaction-ID records cover blocks inside the range only, in increasing
  height order, and each block's IDs recompute to its header's merkle root;
- every event's transaction is among the IDs recorded for its block;
- where the manifest carries a value root, the value records walk cleanly within
  the file, their count matches the manifest, and the value root matches;

The startup check covers the whole output directory: every range must verify on
its own, the ranges must be contiguous, and each `prev_hash` must equal the
previous range's tip hash. A deleted or gapped directory stops the daemon rather
than letting it resume above the gap.

## What it does not prove

Contiguity is not completeness. The chain check proves the ranges on disk follow
one another, but nothing on disk lies below the first range, so a directory that
starts at height 145000 walks cleanly and is still not the chain from genesis.
`scan.floor` narrows that gap to a height someone wrote down and meant. Only a
run from genesis closes it.

Verification proves inclusion, not content. Every event's transaction is proved
to be in its block, but amounts, value digests, and script fields are not
re-derived from the chain's transactions; they are committed by the event root
and taken from the extractor. Re-fetching sampled ranges and re-checking events
against raw transactions is the audit that closes this gap.

Claim values are digested, not stored. An event carries `value_len` and
`value_sha256`; the metadata itself is never decoded. The built-in views do not
need it, but a later content view does.

A spend of a claim created before the range produces no event at all rather than
an error. That is why a mid-history start is refused unless a verified range ends
at `start - 1`: the spend index starts empty, and the spend would quietly vanish
from the event log.

## Exit codes

| code | meaning |
|---|---|
| 0 | success, or help was requested |
| 1 | config, source, or verification failure |
| 2 | unknown command |

## Layout

    cmd/lbry-claimer   the daemon entry point
    internal/chain     header parsing, claim extraction, proof of work, difficulty
    internal/claim     claim script parsing and the spend index
    internal/config    typed configuration and layered loading
    internal/daemon    the loop
    internal/index     query views over the event log
    internal/logging   zap
    internal/scan      the output contract, roots, inclusion checks, and verifier
    internal/source    the mempool client and the fixture reader
    internal/trie      claim trie state, checkpoint, winner, entity, content, and token views

See `AGENTS.md` for how to build, test, and work in this repository.