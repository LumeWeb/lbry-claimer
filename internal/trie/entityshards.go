package trie

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

var entityShardNames = newShardScheme("entities")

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
func EntityShardsDir(dir string) string { return filepath.Join(dir, entityShardNames.dirName) }
func EntityShardsManifestPath(dir string) string {
	return filepath.Join(dir, entityShardNames.manifestName)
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
		state:    filepath.Join(dir, entityShardNames.stateName),
		temp:     entityShardNames.tempPattern,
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
	bySlot := groupShards(rows, entitiesShardDomain, entityShardBits, func(e Entity) string { return e.Name })
	return commitShards(entityShardView(dir), bySlot, nil, height, trieHeight, tipHash, func(e Entity) string {
		return e.Name
	})
}

// EntityShardsBound reports whether the sharded entity view in dir is bound to
// the given checkpoint state.
func EntityShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	return entityShardView(dir).bound(height, trieHeight, tipHash)
}

// EntityUpdates folds one range's events into per-name record updates without
// holding every row: creates and updates append their event under the name's
// claim, and spends attach by claim id through owners. Owners gains the range's
// creates and carries them across ranges, exactly as groupEntities' owner map
// does over full coverage: a spend of a claim created in an earlier range still
// resolves, and a spend of a claim this coverage never saw created is dropped.
// The returned map feeds MergeEntityShards, whose fold produces the same rows
// groupEntities would over the union of the ranges.
func EntityUpdates(events []chain.Event, owners map[string]string) map[string]map[string][]chain.Event {
	updates := make(map[string]map[string][]chain.Event)
	for _, ev := range events {
		switch ev.Op {
		case opClaimName, opUpdateClaim:
			if ev.Name == "" || ev.ClaimID == "" {
				continue
			}
			byClaim, ok := updates[ev.Name]
			if !ok {
				byClaim = make(map[string][]chain.Event)
				updates[ev.Name] = byClaim
			}
			byClaim[ev.ClaimID] = append(byClaim[ev.ClaimID], ev)
			owners[ev.ClaimID] = ev.Name
		case opClaimSpend:
			if ev.ClaimID == "" {
				continue // unresolved spend: nothing to attach it to
			}
			name, ok := owners[ev.ClaimID]
			if !ok {
				continue // spend of a claim this coverage never saw created
			}
			byClaim, ok := updates[name]
			if !ok {
				byClaim = make(map[string][]chain.Event)
				updates[name] = byClaim
			}
			byClaim[ev.ClaimID] = append(byClaim[ev.ClaimID], ev)
		}
	}
	return updates
}

// MergeEntityShards folds one range's per-name record updates into the sharded
// entity view in dir, bound to height, trieHeight, and tipHash. Only the slots
// the touched names hash to are read back (verified against their own headers);
// each touched name's claims merge records in arrival order under the same
// stable sort groupEntities applies -- height, then tx id -- claims stay sorted
// by claim id, and every claim's winner flag is recomputed from winners so a
// moved winner clears the old claim and flags the new one, exactly as a full
// regroup does. Untouched occupied slots keep their files and contribute their
// recorded counts to the manifest. An empty updates map touches nothing and
// rebinds the manifest. A writer state that is missing over existing slot files,
// legacy-shaped, or corrupt fails with ErrShardStateUnusable: only
// WriteEntityShards over the full event set can vouch for those bytes.
func MergeEntityShards(dir string, updates map[string]map[string][]chain.Event, winners map[string]Winner, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	names := make([]string, 0, len(updates))
	for name := range updates {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := make([]Entity, 0, len(names))
	for _, name := range names {
		byClaim := updates[name]
		claimIDs := make([]string, 0, len(byClaim))
		for id := range byClaim {
			claimIDs = append(claimIDs, id)
		}
		sort.Strings(claimIDs)
		e := Entity{Name: name}
		for _, id := range claimIDs {
			c := EntityClaim{ClaimID: id, Records: byClaim[id]}
			if w, ok := winners[name]; ok && w.ClaimID == id {
				c.Winner = true
			}
			e.Claims = append(e.Claims, c)
		}
		rows = append(rows, e)
	}
	v := entityShardView(dir)
	fold := func(existing []Entity, batch []Entity) []Entity {
		if len(batch) == 0 {
			return existing
		}
		byName := make(map[string]int, len(existing)+len(batch))
		out := existing
		for i, e := range existing {
			byName[e.Name] = i
		}
		for _, u := range batch {
			i, ok := byName[u.Name]
			if !ok {
				out = append(out, Entity{Name: u.Name})
				i = len(out) - 1
				byName[u.Name] = i
			}
			row := &out[i]
			for _, c := range u.Claims {
				j := -1
				for k := range row.Claims {
					if row.Claims[k].ClaimID == c.ClaimID {
						j = k
						break
					}
				}
				if j < 0 {
					recs := make([]chain.Event, len(c.Records))
					copy(recs, c.Records)
					sort.SliceStable(recs, func(a, b int) bool {
						if recs[a].Height != recs[b].Height {
							return recs[a].Height < recs[b].Height
						}
						return recs[a].TxID < recs[b].TxID
					})
					row.Claims = append(row.Claims, EntityClaim{ClaimID: c.ClaimID, Records: recs})
					continue
				}
				// Skip records the claim already holds, keyed by their serialized
				// scalars: a re-fold of a range whose history is on disk must leave
				// the same bytes behind. Identity compares every field the view
				// writes -- Value is excluded because the view never serializes it --
				// and the verified log cannot hold one event twice for a claim, so
				// this only ever drops what a fold placed there itself. Sorted ties
				// keep arrival order exactly as a full regroup's stable sort does.
				seen := make(map[string]struct{}, len(row.Claims[j].Records))
				for _, r := range row.Claims[j].Records {
					if key, err := json.Marshal(r); err == nil {
						seen[string(key)] = struct{}{}
					}
				}
				merged := make([]chain.Event, 0, len(row.Claims[j].Records)+len(c.Records))
				merged = append(merged, row.Claims[j].Records...)
				for _, r := range c.Records {
					if key, err := json.Marshal(r); err == nil {
						if _, dup := seen[string(key)]; dup {
							continue
						}
						seen[string(key)] = struct{}{}
					}
					merged = append(merged, r)
				}
				sort.SliceStable(merged, func(a, b int) bool {
					if merged[a].Height != merged[b].Height {
						return merged[a].Height < merged[b].Height
					}
					return merged[a].TxID < merged[b].TxID
				})
				row.Claims[j].Records = merged
			}
			sort.SliceStable(row.Claims, func(a, b int) bool { return row.Claims[a].ClaimID < row.Claims[b].ClaimID })
			// Recompute every claim's flag from the winners map: a moved winner must
			// clear the old claim and flag the new one, exactly as a full regroup does.
			for j := range row.Claims {
				row.Claims[j].Winner = false
			}
			if w, ok := winners[u.Name]; ok {
				for j := range row.Claims {
					if row.Claims[j].ClaimID == w.ClaimID {
						row.Claims[j].Winner = true
					}
				}
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out
	}
	return mergeCommitShards[Entity, Entity](v, rows, fold, height, trieHeight, tipHash,
		func(e Entity) string { return e.Name },
		func(e Entity) string { return e.Name })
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

// ResetEntityShards removes every artifact the entity shard view owns: the slot
// directory, the manifest, and the writer state beside it. A rebuild that cannot
// fold onto existing state starts from nothing so the next fold repacks the view
// from verified coverage instead of inheriting a state it cannot vouch for.
func ResetEntityShards(dir string) error {
	v := entityShardView(dir)
	if err := os.RemoveAll(v.shardDir); err != nil {
		return fmt.Errorf("remove entity shard dir: %w", err)
	}
	for _, p := range []string{v.manifest, v.state} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", filepath.Base(p), err)
		}
	}
	return nil
}
