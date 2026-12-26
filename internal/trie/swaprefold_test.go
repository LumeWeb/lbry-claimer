package trie

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSwapRefoldMovesStagedArtifactsIntoPlace pins the swap a refold ends with:
// the staged slot directory, writer state, and manifest land in the live
// position so a lookup resolves against the new view, and nothing bound is left
// behind pointing at absent slots. The live directory from before the refold is
// replaced rather than merged into.
func TestSwapRefoldMovesStagedArtifactsIntoPlace(t *testing.T) {
	live := t.TempDir()
	staged := StagingDir(live, "name")

	rows := []NamePointer{{Name: "alpha", ClaimID: "c1", Height: 1}}
	if _, err := MergeNameShards(staged, rows, 1, 0, "tip-a"); err != nil {
		t.Fatalf("stage fold: %v", err)
	}
	v := nameShardView(live)
	for _, p := range []string{v.manifest, v.state} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("live artifact %s exists before the swap: %v", p, err)
		}
	}

	if err := SwapRefold("name", staged, live); err != nil {
		t.Fatalf("swap: %v", err)
	}
	for _, p := range []string{v.manifest, v.state, v.shardDir} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("live artifact %s missing after the swap: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(staged, nameShardNames.dirName)); !os.IsNotExist(err) {
		t.Errorf("staged slot directory still present after the swap: %v", err)
	}

	got, err := LookupNames(live, "al")
	if err != nil {
		t.Fatalf("lookup after swap: %v", err)
	}
	if len(got) != 1 || got[0].Name != "alpha" {
		t.Errorf("lookup after swap = %+v, want one row for alpha", got)
	}
}

// TestSwapRefoldClearsStaleAside pins that an aside left by an earlier
// interrupted swap does not block a later one: the previous generation is cleared
// before the live directory moves, so the rename never meets a populated target.
func TestSwapRefoldClearsStaleAside(t *testing.T) {
	live := t.TempDir()
	staged := StagingDir(live, "name")
	rows := []NamePointer{{Name: "alpha", ClaimID: "c1", Height: 1}}
	if _, err := MergeNameShards(staged, rows, 1, 0, "tip-a"); err != nil {
		t.Fatalf("stage fold: %v", err)
	}

	v := nameShardView(live)
	if err := os.MkdirAll(filepath.Join(v.shardDir+".old", "stale"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v.shardDir+".old", "stale", "x"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := SwapRefold("name", staged, live); err != nil {
		t.Fatalf("swap over a stale aside: %v", err)
	}
	got, err := LookupNames(live, "al")
	if err != nil {
		t.Fatalf("lookup after swap: %v", err)
	}
	if len(got) != 1 || got[0].Name != "alpha" {
		t.Errorf("lookup after swap = %+v, want one row for alpha", got)
	}
	if _, err := os.Stat(v.shardDir + ".old"); !os.IsNotExist(err) {
		t.Errorf("stale aside still present after the swap: %v", err)
	}
}
