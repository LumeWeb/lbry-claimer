package trie

import (
	"maps"
	"path/filepath"
	"slices"
	"sort"
)

var winnersShardNames = newShardScheme("winners")

// WinnersShardsFormat is written into every winners shards manifest. Like the
// range, index, winners, and entities formats, changing it silently invalidates
// every shard set already written; TestCommitmentIdentities pins it. The domain
// separator below decides which slot a name lands in, so it is pinned by the
// same test: changing either identity moves every name to a different slot.
const (
	WinnersShardsFormat = "lbry-winners-shards/1"
	winnersShardDomain  = "lbry-winners/shards/1\n"
)

// shardBits is the slot count of the sharded winner view: 1<<shardBits slots.
// Measured at chain scale the winner view holds roughly 34.35M rows; at 4,096
// slots one slot is about 2.5 MB, small enough for a reader to fetch whole. The
// manifest stays slim -- it carries no per-slot list -- so the slot count costs
// nothing to carry.
const shardBits = 12

// WinnersShardsDir and WinnersShardsManifestPath are where the sharded winner
// view lives inside a trie directory. Slot files sit in their own subdirectory;
// neither the directory nor the manifest name parses as a range, so the range
// walk skips them with the rest of the trie state.
func WinnersShardsDir(dir string) string { return filepath.Join(dir, winnersShardNames.dirName) }
func WinnersShardsManifestPath(dir string) string {
	return filepath.Join(dir, winnersShardNames.manifestName)
}

// winnersShardView configures the shared shard primitives for the winner view.
// Its identities are pinned by TestCommitmentIdentities; the state file beside
// the manifest records each occupied slot's body sha256 from the last commit,
// and only the daemon reads it.
func winnersShardView(dir string) shardView {
	return shardView{
		viewName: "winners",
		noun:     "winner",
		rowLabel: "winner",
		domain:   winnersShardDomain,
		bits:     shardBits,
		format:   WinnersShardsFormat,
		dir:      dir,
		shardDir: WinnersShardsDir(dir),
		manifest: WinnersShardsManifestPath(dir),
		state:    filepath.Join(dir, winnersShardNames.stateName),
		temp:     winnersShardNames.tempPattern,
	}
}

// WriteWinnersShards writes the winner view as one file per occupied slot plus
// its manifest into dir, binding them to height, trieHeight, and tipHash. Rows
// within a slot stay sorted by name, matching winners.jsonl, which shares the
// ordering source. The commit runs through the shared shard primitives in
// shardstore.go: an unchanged slot keeps the file already on disk instead of
// committing identical bytes again, a slot whose last winner left is pruned,
// and the state file plus the manifest are written after the slot files, each
// write atomic, so a crash never leaves a half-written shard set behind a bound
// manifest.
func WriteWinnersShards(dir string, winners map[string]Winner, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	bySlot := make(map[int][]Winner)
	for _, name := range slices.Sorted(maps.Keys(winners)) {
		slot := shardSlot(winnersShardDomain, name, shardBits)
		bySlot[slot] = append(bySlot[slot], winners[name])
	}
	return commitShards(winnersShardView(dir), bySlot, nil, height, trieHeight, tipHash, func(w Winner) string {
		return w.Name
	})
}

// WinnersShardsBound reports whether the sharded winner view in dir is bound to
// the given checkpoint state.
func WinnersShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	return winnersShardView(dir).bound(height, trieHeight, tipHash)
}

// WinnerDelta is one name's winner state after a range: Present true replaces the
// name's row with Winner; Present false drops it (no active best claim at the
// checkpoint anymore). MergeWinnersShards folds deltas into the shard set already
// on disk, so a commit reads back only the slots the range touched instead of
// holding every winner for the whole coverage.
type WinnerDelta struct {
	Name    string
	Winner  Winner
	Present bool
}

// MergeWinnersShards folds one range's winner deltas into the sharded winner
// view in dir, bound to height, trieHeight, and tipHash. Only the slots the
// deltas touch are read back (verified against their own headers), folded by
// name, and rewritten; untouched occupied slots keep their files and contribute
// their recorded counts to the manifest. Rows within a slot stay sorted by name,
// matching winners.jsonl, which shares the ordering source. An empty delta map
// touches nothing and rebinds the manifest. A writer state that is missing over
// existing slot files, legacy-shaped, or corrupt fails with
// ErrShardStateUnusable: only WriteWinnersShards over the full winner map can
// vouch for those rows.
func MergeWinnersShards(dir string, deltas map[string]WinnerDelta, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	names := make([]string, 0, len(deltas))
	for name := range deltas {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := make([]WinnerDelta, 0, len(names))
	for _, name := range names {
		rows = append(rows, deltas[name])
	}
	v := winnersShardView(dir)
	fold := func(existing []Winner, batch []WinnerDelta) []Winner {
		if len(batch) == 0 {
			return existing
		}
		dropped := make(map[string]bool, len(batch))
		for _, d := range batch {
			dropped[d.Name] = true
		}
		out := make([]Winner, 0, len(existing)+len(batch))
		for _, w := range existing {
			if !dropped[w.Name] {
				out = append(out, w)
			}
		}
		for _, d := range batch {
			if d.Present {
				out = append(out, d.Winner)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out
	}
	return mergeCommitShards[Winner, WinnerDelta](v, rows, fold, height, trieHeight, tipHash,
		func(d WinnerDelta) string { return d.Name },
		func(w Winner) string { return w.Name })
}

// LookupWinner reads the winner row for name from the sharded winner view in
// dir. A name with no winner -- its slot is empty, holds no matching row, or has
// no file on disk -- returns false and no error: readers see no winner rather
// than a stale one; the daemon rebuilds an inconsistent view from verified
// coverage. An error means the shard state is missing, unreadable, or tampered
// with; a slot file whose body does not hash to its header's sha256 is never
// trusted. Resolution runs through the shared lookup in shardstore.go, so no
// index that grows with the slot count is ever downloaded.
func LookupWinner(dir, name string) (Winner, bool, error) {
	found, err := lookupShards[Winner](winnersShardView(dir), name, func(w Winner, k string) bool {
		return w.Name == k
	})
	if err != nil || len(found) == 0 {
		return Winner{}, false, err
	}
	return found[0], true, nil
}
