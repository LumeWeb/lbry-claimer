# Archive format reference

This page carries the producer-side detail that `README.md` summarizes: what each
file holds, how the roots commit to content, and what every derived view decides
before it is written. A reader querying the archive wants `docs/archive.md`; this
page is for changing or auditing what the daemon writes.

## Range files

Each range is a directory named `%08d-%08d` under `scan.data_dir`, written through
`scan.RangeDir`, because the startup chain check reads heights back out of the
directory name.

- `headers.bin` — one 112-byte header per block, concatenated in height order with
  no separators. Position *i* is height `from + i`, so no height is stored; every
  field the parser needs is recoverable from those bytes.
- `events.jsonl` — one claim or spend event per line, in block order.
- `txids.jsonl` — the transaction IDs of every block that carries claim events, in
  block order, coinbase included. A block without events gets no record. The list
  is a verification artifact, not a transaction index: nothing looks transactions
  up by ID.
- `values.bin` — the raw claim value of every valued event, in event order: a
  four-byte little-endian length followed by the value bytes. There is no offset
  index; positions recompute from the lengths. A range written before values
  existed carries no such file and no value fields in its manifest.
- `manifest.json` — format, range, previous block hash, tip hash, counts, header
  root, event root, tx-id root, and the value count and value root when the range
  carries values. Written last, after the data files.

## Roots

Four roots commit to the content of a range. The header root is SHA-256 over a
domain separator and the raw header bytes. The event root is SHA-256 over a domain
separator and the exact event lines, newline included. The tx-id root is SHA-256
over a domain separator and the exact transaction-ID lines. The value root is
SHA-256 over a domain separator and the exact value-record bytes. The separators
differ, so no root can be mistaken for another.

`prev_hash` is the hash of the block before the range, taken from the first header.
It links one range to the next without parsing every header file. The startup
check requires each `prev_hash` to equal the previous range's tip hash, so a
deleted or gapped directory stops the daemon rather than letting it resume above
the gap.

## Index views

The daemon exports query views under `scan.data_dir/index`, rebuilt from every
verified event after each range. The event log stays the source of truth; the views
are derived and carry no new information.

- `name.jsonl` — every event that carries a name, ordered by name, then height,
  then transaction ID.
- `claim_id.jsonl` — every event that carries a claim ID, ordered by claim ID, then
  height, then transaction ID.
- `tx.jsonl` — every event, ordered by transaction ID, then output, then height.
- `manifest.json` — format, coverage, event count, and one entry per view with its
  file, row count, and root. Written last, after the view files.

Each view root is SHA-256 over a domain separator and the exact view lines. The
separators differ, so one view root can never be mistaken for another. The index
directory is named `index`, which does not parse as a range, so the range walk
skips it. The whole index is rewritten after each range; incremental updates are
not built.

## Trie state and checkpoint

The daemon feeds lbcd's claim trie as it scans, keeping the state needed to resolve
which claim wins a name. Its data lives under `scan.data_dir/trie`, beside the
ranges and the index, with a resume checkpoint inside. The directory does not parse
as a range, so the range walk skips it.

The trie is committed only after a range and its index are durable, and the
checkpoint records the chain height and tip hash of the last verified range. Its
unspent set holds one identity per claim output — name, opcode, and claim id —
not the output's script, and counts its records so an empty name cannot end the
list. A file whose bytes outlast its counted records is refused rather than read.
A checkpoint written before this record layout must be removed before a restart:
the prefix does not distinguish it, so the daemon rebuilds from verified coverage
only once the stale file is gone. A restart trusts state only when both match what is on disk. Missing or
mismatched state is rebuilt by re-fetching every block of the verified coverage;
a trie left ahead of its checkpoint by a crash is rewound with lbcd's
`ResetHeight`.

## Shared rules for the derived views

Every view below follows the same cadence and bindings:

- rewritten after each range's checkpoint, and bound to that checkpoint's height
  and tip hash;
- stale or missing files are rebuilt from verified coverage rather than failing;
- winners are only as complete as the coverage below them, so an archive that
  starts above genesis has views that start at its floor.

Sharded views add one rule: a reader resolves a key to its slot and fetches that
one file instead of the whole view, checking each slot's checksum before trusting
its rows. Slot placement, the slot header format, and the name directory's chunk
walk are documented in `docs/archive.md`.

## Winners

One row per name whose best claim is active, with display-order identifiers
matching the event rows: name, claim id, tx id, vout, amount. The sharded copy
keys on the name.

## Entities

One row per name, with the claims under that name grouped by claim id so
independent claims from different users stay separate records. Each group carries
the claim's own events and a winner flag marking the claim that currently wins the
name. The entity view holds more data than the winner view, so it spreads over more
slots and keeps each slot about as small as a winner slot.

## Content

Pointer rows mapping a content hash to the claim that declares it, carrying the
source kind, the hash, the name, and the claim ID; it never copies the record. The
pointers derive from each range's raw claim values: an update repeating its
original content adds no second pointer, supports declare nothing, and a value
that decodes malformed is skipped rather than wedging the write. Slots key on the
hash alone. A range written before values existed contributes no pointers until
rescanned.

## Token

Pointer rows mapping an indexed word or tag to the claims that carry it. Titles
contribute their word tokens and tags contribute whole tags, lowercased and
trimmed; a claim updating with unchanged wording adds no second row, and each token
keeps only its newest entries so one lookup stays small. Slots key on the token
alone.

## Channel

Pointer rows mapping a signing channel's claim ID to the items it published. The
link is cryptographic rather than a value field: a signed envelope names the
signing channel, and a row is kept only when the item's signature verifies against
one of the keys that channel had published by the time the item arrived, gathered
from certificate claims inside the verified coverage. A channel that later updates
its certificate keeps both sets of rows under the same id. Items whose channel key
is not yet in coverage, items with no usable sign outpoint, and items whose
signature fails are left out; each range logs how many of each it saw. Rows fold to
one entry per item at its newest height.

## Name directory

One row per claim under its name, so a reader can browse and autocomplete names
without scanning the event log. Rows fold to one entry per name and claim ID at its
newest height. Sort order is by lowercased name first, then the exact name, claim
ID, and height, so every casing of a name sits in one run and prefix queries stay
contiguous; rows keep the name's exact casing.

Unlike the sharded views, the directory has no hash slots: it lays rows out in
chunks of a fixed byte size in global sort order, and its manifest records the
chunk size, the chunk count, and the first name of every chunk as boundaries. A
reader locates the chunks a prefix spans from the manifest alone and fetches only
those, checking each chunk's checksum before trusting its rows; a missing or
tampered chunk fails loudly rather than silently truncating the listing.

## Uri

One row per claim that carries a source url, so a reader can resolve whatever
locator a client stored there straight to the claim that carries it. The url is
stored exactly as decoded, with no scheme parsing, no case folding, and no
normalization, and lookups compare whole strings, so two textual forms of one
locator are two rows; a reader holding a variant re-encodes and tries that form.
No claim in any era measured so far carries a source url, so the view starts empty
until clients begin writing one.