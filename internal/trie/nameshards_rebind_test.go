package trie

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestMergeNameShardsRefusesRebindOverMissingChunks pins the empty-fold rebind:
// a fold with no rows must not bind a checkpoint over chunk files that are not
// on disk, because once bound the bound check reports healthy and repair is
// skipped forever. A recorded chunk missing on disk refuses as unusable state,
// which callers turn into one full rewrite over verified coverage.
func TestMergeNameShardsRefusesRebindOverMissingChunks(t *testing.T) {
	dir := t.TempDir()
	rows := []NamePointer{{Name: "alpha", ClaimID: "c1", Height: 1}}
	if _, err := MergeNameShards(dir, rows, 1, 0, "tip-a"); err != nil {
		t.Fatalf("first fold: %v", err)
	}

	v := nameShardView(dir)
	entries, err := os.ReadDir(v.shardDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("shard dir after first fold: %d entries, err %v", len(entries), err)
	}
	if err := os.Remove(filepath.Join(v.shardDir, entries[0].Name())); err != nil {
		t.Fatalf("remove chunk: %v", err)
	}

	_, err = MergeNameShards(dir, nil, 2, 0, "tip-b")
	if !errors.Is(err, ErrShardStateUnusable) {
		t.Errorf("empty fold over missing chunks = %v, want ErrShardStateUnusable", err)
	}
}
