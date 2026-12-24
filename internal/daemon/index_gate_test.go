package daemon

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"go.lumeweb.com/lbry-claimer/internal/index"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/trie"
)

// TestIndexCurrentRequiresRecordedViewFiles pins that a manifest claiming view
// files the store does not have is not current: the rewrite path must come back
// when view data is lost behind an intact manifest.
func TestIndexCurrentRequiresRecordedViewFiles(t *testing.T) {
	dir := t.TempDir()
	m := index.Manifest{
		Format:     index.Format,
		To:         7,
		EventCount: 3,
		Views:      []index.View{{ID: "winners", File: "views/winners.jsonl", Count: 2, Root: "r"}},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(index.ManifestPath(dir), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if indexCurrent(dir, 7, 3) {
		t.Fatal("gate called a store with a missing view file current")
	}
	if err := os.MkdirAll(filepath.Join(dir, "views"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "views", "winners.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !indexCurrent(dir, 7, 3) {
		t.Fatal("gate rejected a store whose recorded view file is present")
	}
}

// TestIndexCurrentBranches pins the gate that skips the start-up index rewrite:
// a manifest matching format, highest height, and event count is current; every
// other case rebuilds.
func TestIndexCurrentBranches(t *testing.T) {
	dir := t.TempDir()
	write := func(m index.Manifest) {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(index.ManifestPath(dir), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if indexCurrent(dir, 10, 3) {
		t.Fatal("absent manifest reported current")
	}
	write(index.Manifest{Format: index.Format, To: 10, EventCount: 3})
	if !indexCurrent(dir, 10, 3) {
		t.Fatal("matching manifest reported stale")
	}
	write(index.Manifest{Format: index.Format, To: 9, EventCount: 3})
	if indexCurrent(dir, 10, 3) {
		t.Fatal("stale height reported current")
	}
	write(index.Manifest{Format: index.Format, To: 10, EventCount: 2})
	if indexCurrent(dir, 10, 3) {
		t.Fatal("stale event count reported current")
	}
	write(index.Manifest{Format: "other", To: 10, EventCount: 3})
	if indexCurrent(dir, 10, 3) {
		t.Fatal("foreign format reported current")
	}
	if err := os.WriteFile(index.ManifestPath(dir), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if indexCurrent(dir, 10, 3) {
		t.Fatal("unparsable manifest reported current")
	}
}

// TestStartSkipsIndexRewriteWhenCurrent runs the spends fixture once so the store
// holds an index bound to its verified coverage, then seeds a second runner over
// the same store: the start-up rewrite is skipped. A stale manifest forces the
// rewrite back on, which is what makes the gate load-bearing rather than inert.
func TestStartSkipsIndexRewriteWhenCurrent(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom

	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- New(cfg, zap.NewNop(), src).Run(ctx) }()

	deadline := time.After(20 * time.Second)
	for {
		ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
		if err == nil && len(ranges) > 0 {
			if _, statErr := os.Stat(trie.CheckpointPath(trie.Dir(cfg.Store.Dir))); statErr == nil {
				break
			}
		}
		select {
		case err := <-done:
			t.Fatalf("daemon stopped before first commit: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			cancel()
			t.Fatal("daemon never committed a range")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	lastTo := ranges[len(ranges)-1].To

	core, logs := observer.New(zap.InfoLevel)
	r := New(cfg, zap.New(core), src)
	r.initViewState()
	if err := r.seed(ranges, lastTo+1, nil); err != nil {
		t.Fatal(err)
	}
	assertMessage(t, logs, "index current; skip start-up rewrite", true)
	assertMessage(t, logs, "index written", false)

	// Stale the manifest and seed again: the rewrite must happen.
	raw, err := os.ReadFile(index.ManifestPath(index.Dir(cfg.Store.Dir)))
	if err != nil {
		t.Fatal(err)
	}
	var m index.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m.To--
	stale, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(index.ManifestPath(index.Dir(cfg.Store.Dir)), stale, 0o644); err != nil {
		t.Fatal(err)
	}

	core2, logs2 := observer.New(zap.InfoLevel)
	r2 := New(cfg, zap.New(core2), src)
	r2.initViewState()
	if err := r2.seed(ranges, lastTo+1, nil); err != nil {
		t.Fatal(err)
	}
	assertMessage(t, logs2, "index written", true)
}

func assertMessage(t *testing.T, logs *observer.ObservedLogs, msg string, want bool) {
	t.Helper()
	found := false
	for _, e := range logs.All() {
		if e.Message == msg {
			found = true
		}
	}
	if found != want {
		t.Fatalf("message %q present=%v want %v", msg, found, want)
	}
}
