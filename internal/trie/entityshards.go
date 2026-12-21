package trie

import (
	"path/filepath"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

const (
	entityShardsDirName      = "entities-shards"
	entityShardsManifestName = "entities-shards-manifest.json"
	entityShardsStateName    = "entities-shards-state.json"
	entityShardsTempPattern  = ".claimer-entities-shards-*"
)

// EntityShardsFormat is written into every entity shards manifest. Like the
// range, index, winners, entities, and winners shards formats, changing it
// silently invalidates every shard set already written; TestCommitmentIdentities
// pins it. The domain separator below decides which slot a name lands in, so it
// is pinned by the same test: changing either identity moves every name to a
// different slot.
const (
	EntityShardsFormat  = "lbry-entities-shards/1"
	entitiesShardDomain = "lbry-entities/shards/1\n"
)

// entityShardBits is the slot count of the sharded entity view:
// 1<<entityShardBits slots. Inference from sampled event rows: the entity view
// holds roughly the verified event log regrouped by name, about 28–33 GB at
// chain scale; at 16,384 slots one slot is about 2 MB, the same class a reader
// fetches whole as a winner slot. The manifest stays slim -- it carries no
// per-slot list -- so the slot count costs nothing to carry.
const entityShardBits = 14

// EntityShardsDir and EntityShardsManifestPath are where the sharded entity
// view lives inside a trie directory, beside the winners shards. Slot files sit
// in their own subdirectory; neither the directory nor the manifest name parses
// as a range, so the range walk skips them with the rest of the trie state.
func EntityShardsDir(dir string) string { return filepath.Join(dir, entityShardsDirName) }
func EntityShardsManifestPath(dir string) string {
	return filepath.Join(dir, entityShardsManifestName)
}

// entityShardView configures the shared shard primitives for the entity view.
// Its identities are pinned by TestCommitmentIdentities; the state file beside
// the manifest records each occupied slot's body sha256 from the last commit,
// and only the daemon reads it.
func entityShardView(dir string) shardView {
	return shardView{
		viewName: "entity",
		noun:     "entity",
		rowLabel: "entity",
		domain:   entitiesShardDomain,
		bits:     entityShardBits,
		format:   EntityShardsFormat,
		dir:      dir,
		shardDir: EntityShardsDir(dir),
		manifest: EntityShardsManifestPath(dir),
		state:    filepath.Join(dir, entityShardsStateName),
		temp:     entityShardsTempPattern,
	}
}

// WriteEntityShards writes the entity view as one file per occupied slot plus
// its manifest into dir, binding them to height, trieHeight, and tipHash. Rows
// within a slot stay sorted by name, matching entities.jsonl, which shares the
// grouping source. An unchanged slot keeps the file already on disk instead of
// committing identical bytes again; a slot whose last row left is pruned. The
// commit runs through the shared shard primitives in shardstore.go: the state
// file and the manifest are written after the slot files, each write atomic, so
// a crash never leaves a half-written shard set behind a bound manifest.
func WriteEntityShards(dir string, events []chain.Event, winners map[string]Winner, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	rows, _ := groupEntities(events, winners)
	return writeEntityShardsFile(dir, rows, height, trieHeight, tipHash)
}

// writeEntityShardsFile distributes the grouped rows across the slot files and
// writes the shard manifest through the shared primitives in shardstore.go.
// Every slot renders on each call, but a slot whose bytes match what the state
// file already records keeps its existing file; the manifest is written last.
func writeEntityShardsFile(dir string, rows []Entity, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	bySlot := make(map[int][]Entity)
	for _, row := range rows {
		slot := shardSlot(entitiesShardDomain, row.Name, entityShardBits)
		bySlot[slot] = append(bySlot[slot], row)
	}
	return commitShards(entityShardView(dir), bySlot, nil, height, trieHeight, tipHash, func(e Entity) string {
		return e.Name
	})
}

// EntityShardsBound reports whether the sharded entity view in dir is bound to
// the given checkpoint state: its manifest matches height, trieHeight, and
// tipHash. Like the other shard bounds it reads only the manifest -- re-hashing
// slot files would read every shard on every start; LookupEntity verifies each
// slot against its own header when a reader fetches it instead. A missing or
// stale manifest is not bound; the daemon rebuilds rather than fails. The daemon
// never reads shard rows back, so nothing decodes them here.
func EntityShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	return entityShardView(dir).bound(height, trieHeight, tipHash)
}

// LookupEntity reads the entity row for name from the sharded entity view in
// dir. A name with no entity -- its slot is empty, holds no matching row, or has
// no file on disk -- returns false and no error: readers see no entity rather
// than a stale one; the daemon rebuilds an inconsistent view from verified
// coverage. An error means the shard state is missing, unreadable, or tampered
// with; a slot file whose body does not hash to its header's sha256 is never
// trusted. Resolution runs through the shared lookup in shardstore.go, so no
// index that grows with the slot count is ever downloaded.
func LookupEntity(dir, name string) (Entity, bool, error) {
	found, err := lookupShards[Entity](entityShardView(dir), name, func(e Entity, k string) bool {
		return e.Name == k
	})
	if err != nil || len(found) == 0 {
		return Entity{}, false, err
	}
	return found[0], true, nil
}
