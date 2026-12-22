# AGENTS.md

How to work in this repository. Read this before changing code.

## What this is

`lbry-claimer` is a Go experiment that streams raw LBRY blocks and writes verifiable
claim ranges. It is not a production archive and has no releases. Work lands on
feature branches cut from `develop`, and pull requests merge into `develop`;
`develop` is the integration branch.

## Commands

    gofmt -l .
    go vet ./...
    go test -count=1 ./...
    go build -o lbry-claimer ./cmd/lbry-claimer

`gofmt -l .` must print nothing. Run the whole gate before committing.

## Verification

Verification runs against the bundled fixtures and `httptest`. Never run against
the live chain at scale, and keep runs short.

Fixtures live in `internal/source/testdata/blocks` (heights 145000–145010) and
`internal/source/testdata/spends` (145151–145161, taken from live chain data,
four resolved spends). Fixtures are exempt from the mid-history guard because
they are test-only.

Running the daemon under `timeout` exits 124 when the kill lands. That is
expected, not a failure.

Check exit codes by running the built binary with output redirected, not by
reading the code.

## Git

- Feature branches off `develop`; pull requests merge into `develop`. Never
  commit to `develop` directly.
- Never `git add -A`. Name every path explicitly.
- One commit per milestone.
- Inspect a branch before checking it out or running anything destructive. Do
  not assume what a branch contains.

## Conventions

**Output.** Commands write through `writer(cmd)`, never `fmt.Printf`. Errors
are printed by `runMainWriters`, which holds the stderr it was given. `appName`
is the single source of the program name.

**Flags.** Shared flags are defined once in `sharedFlags` and attached to every
subcommand. Flags follow the subcommand name. Use `cmd.IsSet` to tell "flag not
given" from "flag given as 0". Help flags are exempt from the daemon prepend.

**Config.** Read the config before any conditional logic it feeds. Layering is
defaults, then YAML, then environment, with `ErrorUnused: true`. There is no hot
reload.

**Directory naming.** `scan.RangeDir` and `scan.RangeDirName` are the only
source of the range directory shape. Never build one by hand. The index lives
beside the ranges: `index.Dir` and `index.ManifestPath` own that shape.

**Trie state.** `trie.Dir` owns the claim trie directory beside the ranges, and
`trie.CheckpointPath` the resume checkpoint inside it. The trie is fed only
after a range and its index are durable. The checkpoint binds height and tip
hash to the last verified range; missing or mismatched state is rebuilt from
verified coverage, and a trie ahead of its checkpoint is rewound with lbcd's
`ResetHeight`. `trie.WinnersPath` and `trie.WinnersManifestPath` own the winner
view beside the checkpoint: one row per winning name, rewritten after each
range's checkpoint, bound to the same height-and-tip-hash triple, and rebuilt
from verified coverage when stale or missing. `trie.WinnersShardsDir` and
`trie.WinnersShardsManifestPath` own the reader-facing shard projection of the
winner view: one file per occupied hash slot, rewritten after each range's
checkpoint and bound to the same triple; its bound check reads only the
manifest, and `trie.LookupWinner` verifies each slot's sha256 on fetch.
`trie.EntitiesPath` and
`trie.EntitiesManifestPath` own the entity view the same way: one row per name,
claims grouped by claim id. `trie.EntityShardsDir` and
`trie.EntityShardsManifestPath` own the shard projection of the entity view the
same way the winners shards do, with its own slot count and file naming;
`trie.LookupEntity` verifies each slot's sha256 on fetch.
`trie.ContentShardsDir` and
`trie.ContentShardsManifestPath` own the content view the same way: pointer rows
mapping a content hash to the claim that declares it, derived from each range's
raw claim values in `values.bin`, rewritten after each range's checkpoint and
bound to the same triple; `trie.LookupContent` verifies each slot's sha256 on
fetch.
`trie.TokenShardsDir` and
`trie.TokenShardsManifestPath` own the token view the same way: pointer rows
mapping an indexed word or tag -- title tokens and whole tags, lowercased and
trimmed -- to the claim that carries it, capped per token to its newest entries,
derived from each range's raw claim values in `values.bin`, rewritten after each
range's checkpoint and bound to the same triple; `trie.LookupToken` verifies
each slot's sha256 on fetch.
`trie.ChannelShardsDir` and
`trie.ChannelShardsManifestPath` own the channel view the same way: pointer rows
mapping a signing channel's claim id to the items it published, one row per item
at its newest height; a row is kept only when the item's signed envelope verifies
against a key the channel had published by the item's height, gathered from
verified coverage, and
`trie.LookupChannel` verifies each slot's sha256 on fetch.
`trie.NameShardsDir` and
`trie.NameShardsManifestPath` own the name directory the same way: one row per
claim under its name, folded to its newest height, sorted by lowercased name so
prefix browsing stays contiguous; rows live in byte-capped chunks in global sort
order with a sparse boundary manifest, and `trie.LookupNames` verifies each
chunk's sha256 on fetch.
`trie.UriShardsDir` and
`trie.UriShardsManifestPath` own the uri view the same way: pointer rows
mapping a claim's source url, stored exactly as decoded with no scheme parsing or
normalization, to the claim that carries it, rewritten after each range's
checkpoint and bound to the same triple; `trie.LookupURI` compares whole
strings, so a variant of a stored url is a different key, and verifies each
slot's sha256 on fetch.

**Structs.** Keep only fields something reads.

**Targets.** Shipping happens only after a range's commit window closes, through
`internal/targets`: the store stays the source of truth and each target keeps its
ledger under `state.dir`, never inside the store. The `http` target is the `dir`
mirror wrapped in a read-only server, not an API client. `BuildTargets` in the
daemon and the validation in `internal/config` are the only places that know a
target type; a new driver adds one arm to each plus its tests.

**Commitment identities.** `scan.Format`, `headerDomain`, `eventDomain`, and
`txidDomain` are written into every manifest and hashed into every root. `index.Format` and the
three view domains in `internal/index` follow the same rule, as do
`trie.WinnersFormat` and the winners domain, and `trie.EntitiesFormat` and
the entities domain, and `trie.WinnersShardsFormat` and the winners-shards
domain that also pins slot placement, and `trie.EntityShardsFormat` and the
entities-shards domain, and `trie.ContentShardsFormat` and the content-shards
domain that also pins slot placement, and `trie.TokenShardsFormat` and the
token-shards domain that also pins slot placement, and
`trie.ChannelShardsFormat` and the channel-shards domain that also pins slot
placement, and `trie.UriShardsFormat` and the uri-shards domain that also pins
slot placement, and `trie.NameShardsFormat` for the name directory, which has no
placement domain: its layout is the global sort order its manifest records
directly.
`TestCommitmentIdentities` pins them. Changing one invalidates every range or
index already written, so change it only with the user's approval. The same
applies to the wire User-Agent.

**CLI surface.** Renaming a flag, command, or default changes the surface. Ask
first; do not do it unilaterally.

**Defaults.** State them structurally with `DefaultText`, and use `HideDefault`
where there is no default. Prose `(required)` stays.

## Algorithms for agents

- Slot placement lives in `shardSlot` in `internal/trie/shardstore.go`: SHA-256 over
  the pinned domain concatenated with the key, read as a big-endian uint16, masked
  to the view's bit count. File-name width follows the bit count. Never hardcode a
  width, slot count, or file name per view; `newShardScheme` owns the on-disk names.
- The fold invariant lives in `SlotSet.Add`: sort by the view comparator, collapse
  each adjacent run of equal items keeping the last row, mark dirty. Order and
  equality arrive as per-view functions, so the generic holds no view knowledge.
- The token view keeps its own buffers on purpose: it merges by key against the
  slot's history and caps rows per token. That is a documented boundary, not drift;
  do not fold it into `SlotSet`.
- Pointer rows derive through `declaringValues`, which owns the op whitelist and the
  skip-not-fatal policy once. The channel view verifies signatures itself and does
  not use that helper.
- The name directory has no hash slots and no placement domain: chunks of
  `nameChunkSize` in global lowercase order, a boundaries list in its manifest, and
  a locate-then-walk binary search on lowercased boundaries for prefix queries.
- Commit order per range: range files, then the range manifest, then the index,
  then trie apply, then the checkpoint, then winners, winner shards, entities,
  entity shards, content, token, channel, name, uri. Derived-view write failures
  wrap `errTrieCommit`; a stale or missing view is rebuilt from verified coverage.
- Identities are pinned by `TestCommitmentIdentities` (formats, domains, bit counts)
  and `TestShardSchemeNaming` (file-name scheme). Changing one invalidates every
  range and view already written; change it only with the user's approval.
- Adding a view: pick a scheme key, pin format/domain/bits in `trie_test.go`, derive
  rows through `declaringValues`, alias or build a `SlotSet`, add the exported
  dir/manifest/bound/lookup wrappers, wire the daemon with its log line, and document
  it in README and `docs/archive.md`.
- Client-facing docs live in `docs/archive.md` with runnable examples in
  `docs/examples/`. Keep those examples executable against fixture output; a doc
  example that has never run is a claim, not documentation.

## Tests

- Assert output, not only exit codes.
- Never hardcode a naming scheme that production code owns. Use `scan.RangeDir`.
- Make the test distinguish the path it claims to exercise.
  `TestRunResumesFromLastRange` once "resumed" through the cold path because a
  hardcoded directory name did not match what `RangeDirName` produced, so
  `VerifiedRanges` found nothing and the daemon fell through to the cold branch.
  It passed for the wrong reason.
- A ported test passes in spirit. Document any adaptation.

## Commits

Verify the file before claiming a fix in a commit message. One commit claimed to
fix a comment it had not touched, and a later commit had to correct it.

## Not built, deliberately

No workers, no publication, no signing, no sharding, no config reload, no
metadata decoding, no DHT or swarm client.

Each of these was cut on purpose. Add one only when a measurement or a consumer
demands it, and say which.

## Open decisions

- **Genesis versus a floor anchor.** The cold run begins at genesis; there is no
  floor anchor. Beginning at genesis is what closes the gap between contiguous
  and complete, so the roughly 2.25M-block cost is accepted as the price of a
  complete chain.
- **Startup cost.** The daemon re-verifies every range on disk at start, which
  is O(ranges) per start. An append-only verified-range index would remove that
  cost but become a second source of truth beside the ranges, so it stays
  deferred until a measurement shows startup re-verification actually hurts.
