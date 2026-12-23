package daemon

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.lumeweb.com/lbry-claimer/internal/config"
	"go.lumeweb.com/lbry-claimer/internal/logging"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/targets"
	"go.lumeweb.com/lbry-claimer/internal/trie"
)

// TestViewSnapshotServedOverMirrorLookup runs the daemon over the spends fixture
// with an http mirror, waits for the catch-up snapshot to land, fetches a shard
// slot over HTTP, reads a token pointer through the production lookup path against
// the mirror layout, and requires the sha256 check to reject a tampered copy of a
// slot. Monolithic view files in the store must stay out of the snapshot, and a
// second publish of an unchanged snapshot records no duplicate ledger row.
//
// Adaptation: the http target's listen address sits behind an unexported field, so
// this test serves the target's exported Handler on an httptest loopback server
// instead of dialing the target's own listener. The mirror is still the symlink
// layout the target produces and the server is still its read-only file handler.
func TestViewSnapshotServedOverMirrorLookup(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom
	dest := t.TempDir()
	cfg.State = config.StateConfig{Dir: t.TempDir()}
	cfg.Targets = []config.TargetConfig{{Type: "http", Name: "mirror", Dir: dest, Addr: "127.0.0.1:0"}}

	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	r := New(cfg, lv.Logger, src)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	// The loop publishes the snapshot on a tick after the tip is reached, so wait
	// for view artifacts in the mirror rather than cancelling at the last range.
	deadline := time.After(20 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dest, trie.DirName, filepath.Base(trie.TokenShardsDir(cfg.Store.Dir)))); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon stopped before publishing a snapshot: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			cancel()
			t.Fatal("daemon never published a view snapshot at catch-up")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// Real coverage now lives in the store: token rows come from the last range's
	// events so the lookup token is one the writer actually indexed.
	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	last := ranges[len(ranges)-1]
	ev, err := scan.ReadEvents(last.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := scan.FillEventValues(last.Dir, ev); err != nil {
		t.Fatal(err)
	}
	rows := trie.TokenRowsFrom(ev)
	if len(rows) == 0 {
		t.Fatal("fixture produced no token rows")
	}
	token := rows[0].Token

	r.lastTipHash = last.Manifest.TipHash
	batch, err := r.viewSnapshotBatch(last.To)
	if err != nil {
		t.Fatal(err)
	}
	var slot targets.Artifact
	for _, a := range batch.Artifacts {
		switch filepath.Base(a.RelPath) {
		case "entities.jsonl", "winners.jsonl", "checkpoint.gob":
			t.Fatalf("snapshot carries monolithic view file %s", a.RelPath)
		}
		// The tamper must land on the slot the token lookup fetches, so pick the
		// token view's slot file rather than the first slot in path order.
		if a.Kind == targets.KindShardSlot && slot.RelPath == "" &&
			strings.Contains(a.RelPath, filepath.Base(trie.TokenShardsDir(cfg.Store.Dir))) {
			slot = a
		}
	}
	if slot.RelPath == "" {
		t.Fatal("snapshot carries no shard-slot artifact")
	}

	srv := httptest.NewServer(handlerOf(t, r.targets[0]))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/" + slot.RelPath)
	if err != nil {
		t.Fatal(err)
	}
	gotSlot, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	wantSlot, err := os.ReadFile(filepath.Join(cfg.Store.Dir, slot.RelPath))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(gotSlot) != string(wantSlot) {
		t.Fatalf("served slot status=%d identical=%v", resp.StatusCode, string(gotSlot) == string(wantSlot))
	}

	wantRows, err := trie.LookupToken(trie.Dir(cfg.Store.Dir), token)
	if err != nil {
		t.Fatal(err)
	}
	gotRows, err := trie.LookupToken(trie.Dir(dest), token)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotRows) != len(wantRows) || gotRows[0].Token != wantRows[0].Token || gotRows[0].ClaimID != wantRows[0].ClaimID {
		t.Fatalf("mirror lookup = %+v, store lookup = %+v", gotRows, wantRows)
	}

	tamper := t.TempDir()
	if err := copyResolved(t, dest, tamper); err != nil {
		t.Fatal(err)
	}
	slotPath := filepath.Join(tamper, slot.RelPath)
	body, err := os.ReadFile(slotPath)
	if err != nil {
		t.Fatal(err)
	}
	body[0] ^= 0xff
	if err := os.WriteFile(slotPath, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := trie.LookupToken(trie.Dir(tamper), token); err == nil {
		t.Fatal("tampered slot passed the sha256 check")
	}

	ledgerPath := filepath.Join(cfg.State.Dir, "mirror", "shipped.jsonl")
	before, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.publishViewSnapshot(context.Background(), last.To); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("unchanged snapshot appended ledger rows: %d -> %d", countNonEmpty(string(before)), countNonEmpty(string(after)))
	}
}

// handlerOf returns the target's read-only file handler.
func handlerOf(t *testing.T, tgt targets.Target) http.Handler {
	t.Helper()
	h, ok := tgt.(interface{ Handler() http.Handler })
	if !ok {
		t.Fatal("target does not serve HTTP")
	}
	return h.Handler()
}

// copyResolved writes a plain-tree copy of dir with links resolved to their
// content, so tampering a copy cannot touch the store or the mirror.
func copyResolved(t *testing.T, src, dst string) error {
	t.Helper()
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		out := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(out, 0o755)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(out, body, 0o644)
	})
}

func countNonEmpty(s string) int {
	n := 0
	for _, line := range splitLines(s) {
		if len(line) > 0 {
			n++
		}
	}
	return n
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
