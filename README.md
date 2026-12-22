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
| `scan.fetch_concurrency` | 32 | block fetches in flight within one range |
| `store.dir` | `data` | where the ranges, index and trie live; the single source of truth |
| `state.dir` | `$XDG_STATE_HOME/lbry-claimer`, else `~/.local/state/lbry-claimer` | machine-local progress such as target ledgers; never inside the store |
| `targets` | none | shipping destinations, one entry each; see Shipping targets |
| `scan.verify` | true | re-read and check each range the daemon writes |
| `scan.floor` | unset | height the ranges on disk must begin at; checked when the daemon starts |

Environment overrides use the `LBRY_CLAIMER_` prefix, with `__` for nesting:

    LBRY_CLAIMER_LOGGING__LEVEL=debug LBRY_CLAIMER_SCAN__DEPTH=500 ./lbry-claimer

## Shipping targets

A target copies each committed range out of the store once its commit window is
closed. Targets are read-only consumers: the store stays the source of truth, and
each target keeps a `shipped.jsonl` ledger under `state.dir`, so progress survives
restarts without touching the store.

| type | keys | behaviour |
|---|---|---|
| `dir` | `dir` | mirror store-relative paths into another directory, writing through a temp file then renaming |
| `http` | `dir`, `addr` | the same mirror exposed read-only over HTTP rooted at the mirror; no API and no tokens |

`http` is the `dir` mirror wrapped in a server: it ships the same bytes and serves
them. An object carries either a store path, raw bytes, or a symlink target, so a
destination that can link objects gets links instead of copies.

    targets:
      - type: dir
        name: mirror
        dir: /mnt/mirror
      - type: http
        name: public
        dir: /mnt/mirror
        addr: 127.0.0.1:8080

`lbry-claimer target-setup [NAME]` configures declared targets once, taking over
the terminal where a driver needs it. A target that cannot be configured ends the
daemon before any scan work begins.

## What a range holds

One range is one directory. The daemon writes its files in a fixed order, so a
crash mid-write leaves an incomplete range that verification rejects.

```mermaid
flowchart LR
    A["fetch blocks"] --> B["parse headers and claim outputs"]
    B --> C["headers.bin events.jsonl txids.jsonl values.bin"]
    C --> D["manifest.json written last"]
    D --> E["index views"]
    E --> F["trie apply"]
    F --> G["checkpoint.gob"]
    G --> H["derived views and their shards"]
```

| file | holds |
|---|---|
| `headers.bin` | 112-byte headers in height order, no separators; position is the height |
| `events.jsonl` | one claim or spend event per line, in block order |
| `txids.jsonl` | transaction IDs of blocks that carry events; verification only |
| `values.bin` | raw claim values, length-prefixed, in event order |
| `manifest.json` | roots, counts, previous and tip hashes; written last |

The manifest's four roots commit to the bytes before them, each over its own
domain separator so no root can be mistaken for another. `prev_hash` links one
range to the next. Root derivation and the exact byte coverage of each root are in
`docs/format.md`.

## What the index holds

Derived query views under `scan.data_dir/index`, rewritten after each range from
every verified event. The event log stays the source of truth; the views carry no
new information.

| file | order |
|---|---|
| `name.jsonl` | name, then height, then tx id |
| `claim_id.jsonl` | claim ID, then height, then tx id |
| `tx.jsonl` | tx id, then output, then height |
| `manifest.json` | one entry per view with file, count, and root; written last |

The index directory does not parse as a range, so the range walk skips it. Roots
and rebuild rules are in `docs/format.md`.

## What the trie holds

lbcd's claim trie and its resume checkpoint live under `scan.data_dir/trie`,
committed only after a range and its index are durable. Every view below is
rewritten after each range's checkpoint, bound to that checkpoint's height and tip
hash, and rebuilt from verified coverage when it is stale or missing.

```mermaid
flowchart TD
    CP["checkpoint.gob: height and tip hash of the last verified range"]
    CP --> W["winners.jsonl"] --> WS["winners-shards/"]
    CP --> E["entities.jsonl"] --> ES["entities-shards/"]
    CP --> C["content pointers"] --> CS["content-shards/"]
    CP --> T["token pointers"] --> TS["token-shards/"]
    CP --> CH["channel pointers"] --> CHS["channel-shards/"]
    CP --> U["uri pointers"] --> US["uri-shards/"]
    CP --> N["name directory"] --> NS["name-shards/ chunks, no slots"]
```

| view | whole file | sharded copy | key |
|---|---|---|---|
| winners | `winners.jsonl` | yes | name |
| entities | `entities.jsonl` | yes | name |
| content | none | yes | content hash |
| token | none | yes | word or tag |
| channel | none | yes | channel claim ID |
| uri | none | yes | stored url, exact string |
| name directory | none | chunks, no slots | whole name, lowercased order |

Two caveats worth carrying forward: winners are only as complete as the coverage
below them, so an archive that starts above genesis has views that start at its
floor; and the channel link is cryptographic, verified against keys the channel
published by the time each item arrived, not copied from a value field. Row shapes,
rebuild rules, and the full linkage rules are in `docs/format.md`; how a reader
queries any of this is in `docs/archive.md`.

## Reading the archive as a client

The sections above describe what the producer writes at a glance; `docs/format.md`
carries the full producer-side detail, and `docs/archive.md` covers a client that
holds a copy of the archive and wants one answer from it: the derived views a
reader queries, the slot placement algorithm behind them, the name directory's
chunk walk, and worked lookups in bash, Python, and ES6 JavaScript. The runnable
examples live in `docs/examples/` and were run against real fixture output before
they were written down.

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