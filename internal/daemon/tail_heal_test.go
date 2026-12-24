package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"go.lumeweb.com/lbry-claimer/internal/config"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/trie"
)

// TestOpenTrieHealsTailFromCheckpoint builds the mismatch a kill inside a commit
// window leaves behind — verified ranges past a checkpoint that binds to an
// earlier range boundary — and requires openTrie to keep the trie state behind
// that boundary and replay only the tail. The healed checkpoint must equal the
// one an uninterrupted run writes, which is what makes the tail replay honest
// rather than merely plausible.
func TestOpenTrieHealsTailFromCheckpoint(t *testing.T) {
	// A complete run over the fixture: its checkpoint records the trie height an
	// uninterrupted daemon reaches.
	fullCfg := fixtureConfig(t)
	fullCfg.Source.Dir = spendsDir
	fullCfg.Scan.Start = spendsFrom
	runToCheckpoint(t, fullCfg, spendsTip)

	store1 := t.TempDir()
	partCfg := fixtureConfig(t)
	partCfg.Source.Dir = spendsDir
	partCfg.Scan.Start = spendsFrom
	partCfg.Store.Dir = store1
	// Stop after the first window commits: the checkpoint binds to its boundary.
	runToCheckpoint(t, partCfg, spendsFrom+3)

	// Copy the range directories the partial run never committed into its store.
	// They carry their own manifests and verify as chain continuations, so the
	// partial store now holds verified coverage past its checkpoint.
	fullRanges, err := scan.VerifiedRanges(fullCfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	partRanges, err := scan.VerifiedRanges(store1)
	if err != nil {
		t.Fatal(err)
	}
	if len(partRanges) == 0 || lastToOf(partRanges) >= lastToOf(fullRanges) {
		t.Fatalf("partial run committed too much: %d ranges, last %d", len(partRanges), lastToOf(partRanges))
	}
	have := make(map[string]bool)
	for _, rng := range partRanges {
		have[filepath.Base(rng.Dir)] = true
	}
	for _, rng := range fullRanges {
		name := filepath.Base(rng.Dir)
		if have[name] {
			continue
		}
		copyDir(t, rng.Dir, filepath.Join(store1, name))
	}

	ranges, err := scan.VerifiedRanges(store1)
	if err != nil {
		t.Fatal(err)
	}
	if lastToOf(ranges) != lastToOf(fullRanges) {
		t.Fatalf("copied coverage does not reach the tip: %d", lastToOf(ranges))
	}

	src, err := Source(partCfg)
	if err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.InfoLevel)
	r := New(partCfg, zap.New(core), src)
	r.initViewState()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := r.openTrie(ctx, ranges); err != nil {
		t.Fatal(err)
	}
	assertMessage(t, logs, "claimtrie healed from checkpoint", true)
	assertMessage(t, logs, "claimtrie state unusable; rebuilding from verified coverage", false)

	cp, err := trie.LoadCheckpoint(trie.CheckpointPath(trie.Dir(store1)))
	if err != nil {
		t.Fatal(err)
	}
	fullCp, err := trie.LoadCheckpoint(trie.CheckpointPath(trie.Dir(fullCfg.Store.Dir)))
	if err != nil {
		t.Fatal(err)
	}
	if cp.Height != fullCp.Height || cp.TrieHeight != fullCp.TrieHeight || cp.Hash != fullCp.Hash {
		t.Fatalf("healed checkpoint (%d %d %s) differs from uninterrupted (%d %d %s)",
			cp.Height, cp.TrieHeight, cp.Hash, fullCp.Height, fullCp.TrieHeight, fullCp.Hash)
	}
	r.ct.Close()
}

// runToCheckpoint starts the daemon over cfg and cancels once the checkpoint
// binds to at least height. It asserts the runner stopped cleanly.
func runToCheckpoint(t *testing.T, cfg *config.Config, height int64) {
	t.Helper()
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- New(cfg, zap.NewNop(), src).Run(ctx) }()

	deadline := time.After(30 * time.Second)
	for {
		cp, err := trie.LoadCheckpoint(trie.CheckpointPath(trie.Dir(cfg.Store.Dir)))
		if err == nil && cp.Height >= height {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon stopped before reaching height %d: %v", height, err)
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			cancel()
			t.Fatalf("daemon never bound a checkpoint at height %d", height)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("daemon stop failed: %v", err)
	}
}

func lastToOf(ranges []scan.Range) int64 {
	if len(ranges) == 0 {
		return 0
	}
	return ranges[len(ranges)-1].To
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
