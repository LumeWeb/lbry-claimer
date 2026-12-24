package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/trie"
	"go.uber.org/zap"
)

// TestRebuildCheckpointPerRange breaks the source mid-rebuild and requires the
// checkpoint to stand at the last range the rebuild finished, so a killed
// rebuild resumes by healing its tail instead of starting over. Without the
// per-range save the checkpoint is still missing when the scan fails and the
// first assertion cannot hold. The healed checkpoint must then equal the one an
// uninterrupted run writes, which is what makes the resume honest.
func TestRebuildCheckpointPerRange(t *testing.T) {
	srcCopy := t.TempDir()
	copyDir(t, "../source/testdata/blocks", srcCopy)

	fullCfg := fixtureConfig(t)
	fullCfg.Source.Dir = srcCopy
	runToCheckpoint(t, fullCfg, 145008)

	partCfg := fixtureConfig(t)
	partCfg.Source.Dir = srcCopy
	runToCheckpoint(t, partCfg, 145004)

	fullRanges, err := scan.VerifiedRanges(fullCfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	partRanges, err := scan.VerifiedRanges(partCfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	have := make(map[string]bool)
	for _, rng := range partRanges {
		have[rng.Dir] = true
	}
	for _, rng := range fullRanges {
		if !have[rng.Dir] {
			copyDir(t, rng.Dir, filepath.Join(partCfg.Store.Dir, filepath.Base(rng.Dir)))
		}
	}
	ranges, err := scan.VerifiedRanges(partCfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ranges) < 2 {
		t.Fatalf("expected at least two verified ranges, got %d", len(ranges))
	}

	cpPath := trie.CheckpointPath(trie.Dir(partCfg.Store.Dir))
	if err := os.Remove(cpPath); err != nil {
		t.Fatalf("remove checkpoint to force rebuild: %v", err)
	}

	parked := t.TempDir()
	second := ranges[1]
	for h := second.From; h < second.To; h++ {
		name := filepath.Join(srcCopy, strconv.FormatInt(h, 10)+".bin")
		if err := os.Rename(name, filepath.Join(parked, filepath.Base(name))); err != nil {
			t.Fatalf("park block %d: %v", h, err)
		}
	}
	defer func() {
		for h := second.From; h < second.To; h++ {
			name := filepath.Join(parked, strconv.FormatInt(h, 10)+".bin")
			if err := os.Rename(name, filepath.Join(srcCopy, strconv.FormatInt(h, 10)+".bin")); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Errorf("restore block %d: %v", h, err)
			}
		}
	}()

	src, err := Source(partCfg)
	if err != nil {
		t.Fatal(err)
	}
	r := New(partCfg, zap.NewNop(), src)
	r.initViewState()
	ctx, cancel := context.WithCancel(context.Background())
	if err := r.openTrie(ctx, ranges); err == nil {
		cancel()
		t.Fatal("rebuild succeeded over a broken source")
	}
	cancel()
	// The failed attempt leaves its trie handle open; a real process exits on
	// this error and releases the store, so close it here to mirror that.
	if r.ct != nil {
		r.ct.Close()
	}

	// Restore before resuming: the heal reads the source for the tail ranges.
	for h := second.From; h < second.To; h++ {
		name := strconv.FormatInt(h, 10) + ".bin"
		if err := os.Rename(filepath.Join(parked, name), filepath.Join(srcCopy, name)); err != nil {
			t.Fatalf("restore block %d: %v", h, err)
		}
	}

	cp, err := trie.LoadCheckpoint(cpPath)
	if err != nil {
		t.Fatalf("checkpoint missing after interrupted rebuild: %v", err)
	}
	if cp.Height != ranges[0].To {
		t.Fatalf("interrupted rebuild checkpoint at %d, want last completed range %d", cp.Height, ranges[0].To)
	}

	src2, err := Source(partCfg)
	if err != nil {
		t.Fatal(err)
	}
	r2 := New(partCfg, zap.NewNop(), src2)
	r2.initViewState()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	if err := r2.openTrie(ctx2, ranges); err != nil {
		t.Fatalf("resumed rebuild failed: %v", err)
	}
	fullCp, err := trie.LoadCheckpoint(trie.CheckpointPath(trie.Dir(fullCfg.Store.Dir)))
	if err != nil {
		t.Fatal(err)
	}
	if cp2, err := trie.LoadCheckpoint(cpPath); err != nil || cp2.Height != fullCp.Height || cp2.TrieHeight != fullCp.TrieHeight || cp2.Hash != fullCp.Hash {
		t.Fatalf("resumed checkpoint differs from uninterrupted run: %+v vs %+v", cp2, fullCp)
	}
	r.ct.Close()
	r2.ct.Close()
}
