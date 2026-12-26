package trie

import (
	"os"
	"testing"
)

// TestResetEntityShardsRemovesEveryOwnedArtifact pins what the reset removes:
// the manifest and the writer state beside it, and the slot directory when a
// fold has created one. Resetting an untouched directory is not an error, so a
// rebuild can call it before folding verified coverage from nothing.
func TestResetEntityShardsRemovesEveryOwnedArtifact(t *testing.T) {
	dir := t.TempDir()
	if _, err := MergeEntityShards(dir, nil, nil, 1, 0, "tip"); err != nil {
		t.Fatalf("first fold: %v", err)
	}
	v := entityShardView(dir)
	for _, p := range []string{v.manifest, v.state} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("artifact %s missing before reset: %v", p, err)
		}
	}

	if err := ResetEntityShards(dir); err != nil {
		t.Fatalf("reset: %v", err)
	}
	for _, p := range []string{v.manifest, v.state, v.shardDir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("artifact %s still present after reset: %v", p, err)
		}
	}

	if err := ResetEntityShards(dir); err != nil {
		t.Fatalf("reset over an untouched directory: %v", err)
	}
}
