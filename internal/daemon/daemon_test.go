package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
	"go.lumeweb.com/lbry-claimer/internal/config"
	"go.lumeweb.com/lbry-claimer/internal/index"
	"go.lumeweb.com/lbry-claimer/internal/logging"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/source"
	"go.lumeweb.com/lbry-claimer/internal/trie"
	"go.uber.org/zap"
)

func fixtureConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Source.Type = "fixture"
	cfg.Source.Dir = "../source/testdata/blocks"
	cfg.Scan.Start = 145000
	cfg.Scan.Depth = 4
	cfg.Scan.Poll = 1
	cfg.Store.Dir = t.TempDir()
	cfg.Scan.Verify = true
	cfg.Logging = logging.Config{Level: "error", Format: "json", Output: "stdout"}
	return cfg
}

// countShardFiles counts the shard files in dir: directories and dot-prefixed
// transient writer temps are not shards. Under the slim manifest, occupancy is
// read from the directory itself.
func countShardFiles(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range entries {
		if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			count++
		}
	}
	return count
}

func TestRunWritesVerifiedRanges(t *testing.T) {
	cfg := fixtureConfig(t)
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- New(cfg, lv.Logger, src).Run(ctx) }()

	// The fixture tip is 145010, so ranges finish quickly and the loop then
	// idles. Wait until the tip is reached, then cancel and require a clean stop.
	// Reaching the tip is not enough to prove a resume: with Depth 4 and a
	// fixture tip of 145010, a cold start would also reach it by scanning only
	// 145007..145010. Requiring the range that begins at last+1 pins the resume.
	want := scan.RangeDirName(145004, 145007)

	deadline := time.After(15 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
			highestVerified(t, cfg.Store.Dir) >= 145010 {
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			return
		}
		select {
		case err := <-done:
			t.Fatalf("daemon stopped before the tip: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("daemon did not reach the fixture tip")
		}
	}
}

func TestRunResumesFromLastRange(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Scan.Start = -1
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Pre-write one verified range so resume has something to read.
	res, err := scan.New(src).Scan(context.Background(), 145000, 145003)
	if err != nil {
		t.Fatal(err)
	}
	// RangeDir builds the name. Hardcoding it here used nine digits per height
	// and produced a directory VerifiedRanges skips, so this test never resumed
	// from anything: it silently fell through to the cold-start path and scanned
	// only the tail of the fixture.
	dir := scan.RangeDir(cfg.Store.Dir, 145000, 145003)
	if _, err := scan.Write(dir, res); err != nil {
		t.Fatal(err)
	}
	if got := scan.RangeDirName(145000, 145003); got != "00145000-00145003" {
		t.Fatalf("RangeDirName = %q", got)
	}

	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- New(cfg, lv.Logger, src).Run(ctx) }()

	// Reaching the tip is not enough to prove a resume: with Depth 4 and a
	// fixture tip of 145010, a cold start would also reach it by scanning only
	// 145007..145010. Requiring the range that begins at last+1 pins the resume.
	want := scan.RangeDirName(145004, 145007)

	deadline := time.After(15 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
			highestVerified(t, cfg.Store.Dir) >= 145010 {
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			return
		}
		select {
		case err := <-done:
			t.Fatalf("daemon stopped before the tip: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("daemon did not reach the fixture tip after resume")
		}
	}
}

// TestRunRebuildsTrieOnCheckpointHashMismatch proves the checkpoint's tip-hash
// binding fires. A checkpoint at the right height but carrying a foreign hash
// is not trusted: the daemon rebuilds the trie from verified coverage and
// saves a checkpoint bound to the ranges it actually verified.
func TestRunRebuildsTrieOnCheckpointHashMismatch(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Scan.Start = -1
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.New(src).Scan(context.Background(), 145000, 145003)
	if err != nil {
		t.Fatal(err)
	}
	dir := scan.RangeDir(cfg.Store.Dir, 145000, 145003)
	if _, err := scan.Write(dir, res); err != nil {
		t.Fatal(err)
	}
	// Height matches the pre-written range; the hash does not.
	fake := trie.Checkpoint{
		Height:     145003,
		TrieHeight: 4,
		Hash:       "0000000000000000000000000000000000000000000000000000000000000000",
	}
	if err := trie.SaveCheckpoint(trie.CheckpointPath(trie.Dir(cfg.Store.Dir)), fake); err != nil {
		t.Fatal(err)
	}

	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- New(cfg, lv.Logger, src).Run(ctx) }()

	want := scan.RangeDirName(145008, 145010)
	deadline := time.After(15 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
			highestVerified(t, cfg.Store.Dir) >= 145010 {
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon stopped before the tip: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("daemon did not reach the fixture tip after rebuild")
		}
	}

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	lastRange := ranges[len(ranges)-1]
	cp, err := trie.LoadCheckpoint(trie.CheckpointPath(trie.Dir(cfg.Store.Dir)))
	if err != nil {
		t.Fatal(err)
	}
	if cp.Height != lastRange.To || cp.Hash != lastRange.Manifest.TipHash {
		t.Fatalf("checkpoint height/hash = %d/%s, want %d/%s",
			cp.Height, cp.Hash, lastRange.To, lastRange.Manifest.TipHash)
	}
	// Rebuild fed 145000..145003 and the scan fed 145004..145010: eleven
	// appended blocks.
	if cp.TrieHeight != 11 {
		t.Fatalf("checkpoint trie height = %d, want 11", cp.TrieHeight)
	}
}

// TestRunRebuildsTrieWhenBehindCheckpoint checks that a checkpoint claiming
// more appended blocks than the trie repositories hold is rebuilt rather than
// aborting the start. The trie repositories and the checkpoint are not written
// in a coordinated order, so a crash can leave exactly this state; here the
// repositories are absent entirely, which any shorter persisted trie resembles.
func TestRunRebuildsTrieWhenBehindCheckpoint(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Scan.Start = -1
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.New(src).Scan(context.Background(), 145000, 145003)
	if err != nil {
		t.Fatal(err)
	}
	dir := scan.RangeDir(cfg.Store.Dir, 145000, 145003)
	if _, err := scan.Write(dir, res); err != nil {
		t.Fatal(err)
	}
	// Height and hash match the pre-written range; the trie height does not:
	// no trie state exists yet, so a checkpoint claiming nine appended blocks
	// is behind whatever the repositories hold.
	fake := trie.Checkpoint{
		Height:     145003,
		TrieHeight: 9,
		Hash:       res.TipHash(),
	}
	if err := trie.SaveCheckpoint(trie.CheckpointPath(trie.Dir(cfg.Store.Dir)), fake); err != nil {
		t.Fatal(err)
	}

	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- New(cfg, lv.Logger, src).Run(ctx) }()

	want := scan.RangeDirName(145008, 145010)
	deadline := time.After(15 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
			highestVerified(t, cfg.Store.Dir) >= 145010 {
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon stopped before the tip: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("daemon did not reach the fixture tip after rebuild")
		}
	}

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	lastRange := ranges[len(ranges)-1]
	cp, err := trie.LoadCheckpoint(trie.CheckpointPath(trie.Dir(cfg.Store.Dir)))
	if err != nil {
		t.Fatal(err)
	}
	if cp.Height != lastRange.To || cp.Hash != lastRange.Manifest.TipHash {
		t.Fatalf("checkpoint height/hash = %d/%s, want %d/%s",
			cp.Height, cp.Hash, lastRange.To, lastRange.Manifest.TipHash)
	}
	// Rebuild fed 145000..145003 and the scan fed 145004..145010: eleven
	// appended blocks; the inflated checkpoint height is gone.
	if cp.TrieHeight != 11 {
		t.Fatalf("checkpoint trie height = %d, want 11", cp.TrieHeight)
	}
}

// TestRunDropsOrphanTrieWithoutRanges checks that trie state left by an
// earlier history is discarded when no verified ranges remain: the daemon must
// not stack new coverage on top of state it cannot tie to any range.
func TestRunDropsOrphanTrieWithoutRanges(t *testing.T) {
	cfg := fixtureConfig(t)
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	runToTip := func(runner *Runner) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- runner.Run(ctx) }()
		want := scan.RangeDirName(145008, 145010)
		deadline := time.After(15 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
				highestVerified(t, cfg.Store.Dir) >= 145010 {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				return
			}
			select {
			case err := <-done:
				t.Fatalf("daemon stopped before the tip: %v", err)
			case <-time.After(20 * time.Millisecond):
			case <-deadline:
				t.Fatal("daemon did not reach the fixture tip")
			}
		}
	}

	// First run: scan the fixture window; ranges, trie state, and index land
	// in the data directory.
	runToTip(New(cfg, lv.Logger, src))

	// Remove every range directory; the trie state survives with no ranges to
	// tie it to.
	entries, err := os.ReadDir(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == trie.DirName {
			continue
		}
		if err := os.RemoveAll(filepath.Join(cfg.Store.Dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}

	// Second run: no verified ranges, so the daemon starts empty and rescans
	// the window. Stale trie state must not survive on top of it.
	src2, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runToTip(New(cfg, lv.Logger, src2))

	cp, err := trie.LoadCheckpoint(trie.CheckpointPath(trie.Dir(cfg.Store.Dir)))
	if err != nil {
		t.Fatal(err)
	}
	if cp.Height != 145010 {
		t.Fatalf("checkpoint height = %d, want 145010", cp.Height)
	}
	// The fixture window is eleven blocks; stale state would have made the
	// trie height twenty-two.
	if cp.TrieHeight != 11 {
		t.Fatalf("checkpoint trie height = %d, want 11", cp.TrieHeight)
	}
}

// TestRunExportsIndex checks the daemon exports the query views beside the
// ranges. The index must cover the seeded events and the ranges the daemon
// scans, and its directory must not disturb range discovery.
func TestRunExportsIndex(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Scan.Start = -1
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Pre-write one verified range so the resume path seeds events into the
	// index as well.
	res, err := scan.New(src).Scan(context.Background(), 145000, 145003)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scan.Write(scan.RangeDir(cfg.Store.Dir, 145000, 145003), res); err != nil {
		t.Fatal(err)
	}

	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- New(cfg, lv.Logger, src).Run(ctx) }()

	want := scan.RangeDirName(145004, 145007)
	deadline := time.After(15 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
			highestVerified(t, cfg.Store.Dir) >= 145010 {
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon stopped before the tip: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("daemon did not reach the fixture tip")
		}
	}

	// The index directory must not disturb range discovery: its name does not
	// parse as a range, so VerifiedRanges skips it.
	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatalf("verified ranges: %v", err)
	}
	if len(ranges) != 3 {
		t.Fatalf("verified ranges = %d, want 3", len(ranges))
	}

	// The expected totals come from the ranges on disk, not hardcoded counts.
	var wantCount int
	var wantFrom, wantTo int64 = -1, -1
	for _, rg := range ranges {
		evs, err := scan.ReadEvents(rg.Dir)
		if err != nil {
			t.Fatal(err)
		}
		wantCount += len(evs)
		for _, ev := range evs {
			if wantFrom < 0 || ev.Height < wantFrom {
				wantFrom = ev.Height
			}
			if ev.Height > wantTo {
				wantTo = ev.Height
			}
		}
	}
	if wantCount == 0 {
		t.Fatal("fixture ranges produced no events")
	}

	raw, err := os.ReadFile(index.ManifestPath(index.Dir(cfg.Store.Dir)))
	if err != nil {
		t.Fatalf("read index manifest: %v", err)
	}
	var m index.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal index manifest: %v", err)
	}
	if m.Format != index.Format {
		t.Errorf("index format = %q, want %q", m.Format, index.Format)
	}
	if m.EventCount != wantCount {
		t.Errorf("index event_count = %d, want %d", m.EventCount, wantCount)
	}
	if m.From != wantFrom || m.To != wantTo {
		t.Errorf("index coverage = [%d, %d], want [%d, %d]", m.From, m.To, wantFrom, wantTo)
	}
	for _, v := range m.Views {
		data, err := os.ReadFile(filepath.Join(index.Dir(cfg.Store.Dir), v.File))
		if err != nil {
			t.Fatalf("read view %s: %v", v.ID, err)
		}
		lines := 0
		for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
			if line != "" {
				lines++
			}
		}
		if lines != v.Count {
			t.Errorf("view %s has %d lines, manifest says %d", v.ID, lines, v.Count)
		}
	}
}

func highestVerified(t *testing.T, dir string) int64 {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return -1
	}
	var last int64 = -1
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		var from, to int64
		if _, err := fmt.Sscanf(e.Name(), "%08d-%08d", &from, &to); err != nil {
			continue
		}
		if _, err := scan.Verify(filepath.Join(dir, e.Name())); err != nil {
			continue
		}
		if to > last {
			last = to
		}
	}
	return last
}

func TestSourceFixture(t *testing.T) {
	cfg := fixtureConfig(t)
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tip, err := src.TipHeight(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tip != 145010 {
		t.Fatalf("tip = %d", tip)
	}
}

func TestSourceRejectsUnknown(t *testing.T) {
	cfg := config.Default()
	cfg.Source.Type = "nope"
	if _, err := Source(cfg); err == nil {
		t.Fatal("expected unsupported source error")
	}
}

// TestRunRefusesMidHistoryStart checks the daemon will not begin at a height
// where the spend state for earlier claims is missing. Without the guard those
// spends vanish from the event log instead of failing.
func TestRunRefusesMidHistoryStart(t *testing.T) {
	cfg := config.Default()
	cfg.Source.Type = "mempool"
	cfg.Source.BaseURL = "http://127.0.0.1:1"
	cfg.Scan.Start = 145000
	cfg.Store.Dir = t.TempDir()
	cfg.Logging = logging.Config{Level: "error", Format: "json", Output: "stdout"}

	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = New(cfg, lv.Logger, src).Run(context.Background())
	if err == nil {
		t.Fatal("daemon accepted a mid-history start with no spend state")
	}
	if !strings.Contains(err.Error(), "claim spend state would be incomplete") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestRunAllowsFixtureStart confirms the guard does not break test sources.
func TestRunAllowsFixtureStart(t *testing.T) {
	cfg := fixtureConfig(t)
	if err := scan.RequireStart(cfg.Scan.Start, -1, cfg.Source.Type == "fixture"); err != nil {
		t.Fatalf("fixture start refused: %v", err)
	}
}

// TestRunRefusesBrokenChain checks that the daemon refuses to extend output
// that is not one continuous chain. VerifiedRanges skips directories that do
// not verify, so without the chain walk a deleted middle range would let the
// daemon resume above the gap and quietly produce a forked history.
func TestRunRefusesBrokenChain(t *testing.T) {
	cfg := config.Default()
	cfg.Source.Type = "fixture"
	cfg.Source.Dir = "../source/testdata/blocks"
	cfg.Store.Dir = t.TempDir()
	cfg.Scan.Poll = 1
	cfg.Logging = logging.Config{Level: "error", Format: "json", Output: "stdout"}

	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runner := New(cfg, lv.Logger, src)

	// Lay down three contiguous ranges, then delete the middle one. Deleting
	// the first would leave a single range, which is a chain by itself; the
	// chain walk can only catch a hole between two surviving ranges.
	for _, r := range [][2]int64{{145000, 145003}, {145004, 145007}, {145008, 145010}} {
		res, err := scan.New(src).Scan(context.Background(), r[0], r[1])
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("%08d-%08d", r[0], r[1])
		if _, err := scan.Write(filepath.Join(cfg.Store.Dir, name), res); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(filepath.Join(cfg.Store.Dir, "00145004-00145007")); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = runner.Run(ctx)
	if err == nil {
		t.Fatal("daemon accepted output with a deleted middle range")
	}
	if !strings.Contains(err.Error(), "not a chain") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestRunRefusesChainBelowFloor checks the floor anchor at the daemon. Losing
// the first range leaves the remainder contiguous, so the plain chain walk
// passes and the daemon would resume from 145004 as though nothing were
// missing. With scan.floor recorded at 145000 the daemon refuses instead.
func TestRunRefusesChainBelowFloor(t *testing.T) {
	cfg := config.Default()
	cfg.Source.Type = "fixture"
	cfg.Source.Dir = "../source/testdata/blocks"
	cfg.Store.Dir = t.TempDir()
	cfg.Scan.Poll = 1
	cfg.Scan.Floor = 145000
	cfg.Logging = logging.Config{Level: "error", Format: "json", Output: "stdout"}

	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runner := New(cfg, lv.Logger, src)

	for _, r := range [][2]int64{{145000, 145003}, {145004, 145007}, {145008, 145010}} {
		res, err := scan.New(src).Scan(context.Background(), r[0], r[1])
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("%08d-%08d", r[0], r[1])
		if _, err := scan.Write(filepath.Join(cfg.Store.Dir, name), res); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(filepath.Join(cfg.Store.Dir, "00145000-00145003")); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = runner.Run(ctx)
	if err == nil {
		t.Fatal("daemon resumed above the recorded floor")
	}
	if !strings.Contains(err.Error(), "not a chain") {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(err.Error(), "above the recorded floor") {
		t.Fatalf("error does not mention the floor: %v", err)
	}
}

// TestColdStartBeginsAtGenesis checks that a run with no verified range and no
// explicit start begins at genesis. The previous default computed tip-Depth+1,
// which the spend guard refuses, so an empty output directory could not start
// at all under the default configuration. The unreachable base URL proves the
// cold path no longer needs the tip.
func TestColdStartBeginsAtGenesis(t *testing.T) {
	cfg := config.Default()
	cfg.Source.Type = "mempool"
	cfg.Source.BaseURL = "http://127.0.0.1:1"
	cfg.Scan.Start = -1
	cfg.Store.Dir = t.TempDir()

	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := New(cfg, zap.NewNop(), src).startHeight(context.Background(), nil)
	if err != nil {
		t.Fatalf("cold start refused: %v", err)
	}
	if got != 1 {
		t.Fatalf("cold start = %d, want 1", got)
	}
}

// TestAddressNamesTheEndpoint pins that the startup log says where the daemon
// reads blocks from. Logging only the source type named the API style and not
// the explorer, so the line never said which host was being queried.
func TestAddressNamesTheEndpoint(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Type = ""
	cfg.Source.BaseURL = "https://mempool.lbry.org"
	if got := (&Runner{cfg: cfg}).address(); got != "https://mempool.lbry.org" {
		t.Errorf("address() = %q, want the endpoint", got)
	}
	cfg.Source.Type = "fixture"
	cfg.Source.Dir = "../source/testdata/blocks"
	if got := (&Runner{cfg: cfg}).address(); got != cfg.Source.Dir {
		t.Errorf("address() = %q, want the fixture directory", got)
	}
}

// spendsFixture pins measured facts of the spends fixture window: the claim
// created at 145151 wins its name through the end of the window (trie height
// 11), and the window ends at tip 145161. These are fixture measurements, not
// production naming.
const (
	spendsDir     = "../source/testdata/spends"
	spendsFrom    = 145151
	spendsTip     = 145161
	spendsName    = "ucberkeley-vHUDJ4w4GHg"
	spendsClaimID = "aabf0146c1523b4319ed74f062263225db62e086"
	spendsAmount  = int64(100000000)
)

// TestRunWritesWinnerView runs the daemon over the spends fixture and asserts
// what the winner view says: a row for the winning name bound to the last
// checkpoint, with display-order identifiers that match the event rows. It then
// corrupts the winners file and restarts, proving the rebuild path restores it
// from the trie instead of failing or exporting an empty view.
func TestRunWritesWinnerView(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	// With Depth 4 the ranges are 145151..145154, 145155..145158, and the
	// partial last range 145159..145161; reaching its directory proves the tip.
	want := scan.RangeDirName(spendsTip-2, spendsTip)
	runToTip := func(runner *Runner) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- runner.Run(ctx) }()
		deadline := time.After(15 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
				highestVerified(t, cfg.Store.Dir) >= spendsTip {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				return
			}
			select {
			case err := <-done:
				t.Fatalf("daemon stopped before the tip: %v", err)
			case <-time.After(20 * time.Millisecond):
			case <-deadline:
				t.Fatal("daemon did not reach the fixture tip")
			}
		}
	}

	// First run: scan the window; the winners file lands in the trie directory.
	runToTip(New(cfg, lv.Logger, src))

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	last := ranges[len(ranges)-1]
	trieDir := trie.Dir(cfg.Store.Dir)

	data, err := os.ReadFile(trie.WinnersPath(trieDir))
	if err != nil {
		t.Fatalf("read winners file: %v", err)
	}
	var winner *trie.Winner
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var w trie.Winner
		if err := json.Unmarshal([]byte(line), &w); err != nil {
			t.Fatalf("decode winner row: %v", err)
		}
		if w.Name == spendsName {
			winner = &w
		}
	}
	if winner == nil {
		t.Fatalf("no winner row for %q in:\n%s", spendsName, data)
	}
	if winner.ClaimID != spendsClaimID || winner.Amount != spendsAmount || winner.Vout != 0 {
		t.Fatalf("winner row = %+v, want claim %s amount %d vout 0", *winner, spendsClaimID, spendsAmount)
	}

	// The manifest binds the file to the last checkpoint and counts its rows.
	md, err := os.ReadFile(trie.WinnersManifestPath(trieDir))
	if err != nil {
		t.Fatalf("read winners manifest: %v", err)
	}
	var m trie.WinnersManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatalf("decode winners manifest: %v", err)
	}
	if m.Format != trie.WinnersFormat || m.Height != last.To || m.TipHash != last.Manifest.TipHash {
		t.Fatalf("winners manifest = %+v, want format %s height %d tip %s",
			m, trie.WinnersFormat, last.To, last.Manifest.TipHash)
	}
	if m.TrieHeight != int64(spendsTip-spendsFrom+1) {
		t.Fatalf("winners manifest trie height = %d, want %d", m.TrieHeight, spendsTip-spendsFrom+1)
	}
	if m.Count != len(strings.Split(strings.TrimSpace(string(data)), "\n")) {
		t.Fatalf("manifest count = %d, file rows differ", m.Count)
	}

	// Display order matches the event log: some row across the verified ranges
	// carries the same txid and vout as the winner. The winning outpoint is the
	// claim's latest update, which may sit in any range, so every range is read.
	found := false
	for _, rg := range ranges {
		events, err := scan.ReadEvents(rg.Dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			if ev.ClaimID == winner.ClaimID && ev.TxID == winner.TxID && ev.Vout == winner.Vout {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("no event row matches the winner row (txid %s vout %d)", winner.TxID, winner.Vout)
	}

	// Corrupt the winners file and restart: the daemon must rebuild it from
	// the trie rather than fail or export nothing.
	if err := os.WriteFile(trie.WinnersPath(trieDir), []byte("not json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src2, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runToTip(New(cfg, lv.Logger, src2))

	data2, err := os.ReadFile(trie.WinnersPath(trieDir))
	if err != nil {
		t.Fatalf("read rebuilt winners file: %v", err)
	}
	if !strings.Contains(string(data2), spendsName) || !strings.Contains(string(data2), spendsClaimID) {
		t.Fatalf("rebuilt winners file lost the fixture winner:\n%s", data2)
	}
}

// TestRunWritesEntityView pins that a run to the fixture tip writes an entity
// view in the trie directory: the fixture name gets one row, its claims are
// grouped by claim id, the winning claim is flagged, and spend rows attach to
// their claim even though they carry no name. It also proves the rebuild path:
// a corrupted entities file is rebuilt from verified coverage at the next
// start instead of failing or exporting nothing.
func TestRunWritesEntityView(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	want := scan.RangeDirName(spendsTip-2, spendsTip)
	runToTip := func(runner *Runner) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- runner.Run(ctx) }()
		deadline := time.After(15 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
				highestVerified(t, cfg.Store.Dir) >= spendsTip {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				return
			}
			select {
			case err := <-done:
				t.Fatalf("daemon stopped before the tip: %v", err)
			case <-time.After(20 * time.Millisecond):
			case <-deadline:
				t.Fatal("daemon did not reach the fixture tip")
			}
		}
	}

	// First run: scan the window; the entities file lands in the trie directory.
	runToTip(New(cfg, lv.Logger, src))

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	last := ranges[len(ranges)-1]
	trieDir := trie.Dir(cfg.Store.Dir)

	data, err := os.ReadFile(trie.EntitiesPath(trieDir))
	if err != nil {
		t.Fatalf("read entities file: %v", err)
	}
	var entities []trie.Entity
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var e trie.Entity
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("decode entity row: %v", err)
		}
		entities = append(entities, e)
	}

	// The manifest binds the file to the last checkpoint and counts what the
	// rows actually hold; counts are self-consistent, never hardcoded.
	md, err := os.ReadFile(trie.EntitiesManifestPath(trieDir))
	if err != nil {
		t.Fatalf("read entities manifest: %v", err)
	}
	var m trie.EntitiesManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatalf("decode entities manifest: %v", err)
	}
	if m.Format != trie.EntitiesFormat || m.Height != last.To || m.TipHash != last.Manifest.TipHash {
		t.Fatalf("entities manifest = %+v, want format %s height %d tip %s",
			m, trie.EntitiesFormat, last.To, last.Manifest.TipHash)
	}
	if m.TrieHeight != int64(spendsTip-spendsFrom+1) {
		t.Fatalf("entities manifest trie height = %d, want %d", m.TrieHeight, spendsTip-spendsFrom+1)
	}
	if m.NameCount != len(entities) {
		t.Fatalf("manifest name count = %d, file rows differ", m.NameCount)
	}
	claims := 0
	for _, e := range entities {
		claims += len(e.Claims)
	}
	if m.ClaimCount != claims {
		t.Fatalf("manifest claim count = %d, rows hold %d", m.ClaimCount, claims)
	}

	// The fixture name gets one row with its winning claim flagged, and the
	// spend of the create outpoint attaches to that claim: spend rows carry no
	// name, so attachment proves grouping by claim id on real data. The spend
	// row's txid is the spent outpoint's, which here is the create row's txid.
	var uc *trie.Entity
	for i := range entities {
		if entities[i].Name == spendsName {
			uc = &entities[i]
		}
	}
	if uc == nil {
		t.Fatalf("no entity row for %q in:\n%s", spendsName, data)
	}
	var winning *trie.EntityClaim
	for i := range uc.Claims {
		if uc.Claims[i].ClaimID == spendsClaimID {
			winning = &uc.Claims[i]
		}
	}
	if winning == nil {
		t.Fatalf("entity for %q has no claim %s:\n%s", spendsName, spendsClaimID, data)
	}
	if !winning.Winner {
		t.Errorf("claim %s under %q is the winner but not flagged", spendsClaimID, spendsName)
	}
	createTxID := ""
	for _, r := range winning.Records {
		if r.Height == spendsFrom && r.Op == "claim_name" {
			createTxID = r.TxID
		}
	}
	if createTxID == "" {
		t.Fatalf("no create row at height %d in claim %s records", spendsFrom, spendsClaimID)
	}
	spendAttached := false
	for _, r := range winning.Records {
		if r.Op == "claim_spend" && r.TxID == createTxID {
			spendAttached = true
		}
	}
	if !spendAttached {
		t.Fatalf("spend of the create outpoint (%s) did not attach to claim %s", createTxID, spendsClaimID)
	}

	// The other fixture names each get a row too; their claim records are
	// covered by the grouping test, here only presence is pinned.
	for _, name := range []string{"hayati", "trylang"} {
		if !strings.Contains(string(data), name) {
			t.Errorf("entities file has no row for %q", name)
		}
	}

	// Corrupt the entities file and restart: the daemon must rebuild it from
	// verified coverage rather than fail or export nothing. The winners file is
	// left intact, so this also proves the entity rebuild runs on a loaded
	// winner map.
	if err := os.WriteFile(trie.EntitiesPath(trieDir), []byte("not json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src2, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runToTip(New(cfg, lv.Logger, src2))

	data2, err := os.ReadFile(trie.EntitiesPath(trieDir))
	if err != nil {
		t.Fatalf("read rebuilt entities file: %v", err)
	}
	if !strings.Contains(string(data2), spendsName) || !strings.Contains(string(data2), spendsClaimID) {
		t.Fatalf("rebuilt entities file lost the fixture entity:\n%s", data2)
	}
	if !trie.EntitiesBound(trieDir, last.To, int64(spendsTip-spendsFrom+1), last.Manifest.TipHash) {
		t.Fatal("rebuilt entities file is not bound to the checkpoint")
	}
}

// TestRunWritesWinnerShards pins that a run to the fixture tip writes the
// sharded winner view in the trie directory: every winner is reachable through
// LookupWinner, the manifest binds to the last checkpoint, and occupied slots
// are exactly the ones the winner names hash to. It also proves the rebuild
// path: a deleted shard manifest is rebuilt from the loaded winner map at the
// next start instead of failing or exporting nothing.
func TestRunWritesWinnerShards(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	want := scan.RangeDirName(spendsTip-2, spendsTip)
	runToTip := func(runner *Runner) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- runner.Run(ctx) }()
		deadline := time.After(15 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
				highestVerified(t, cfg.Store.Dir) >= spendsTip {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				return
			}
			select {
			case err := <-done:
				t.Fatalf("daemon stopped before the tip: %v", err)
			case <-time.After(20 * time.Millisecond):
			case <-deadline:
				t.Fatal("daemon did not reach the fixture tip")
			}
		}
	}

	// First run: scan the window; shard files and the manifest land in the trie
	// directory.
	runToTip(New(cfg, lv.Logger, src))

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	last := ranges[len(ranges)-1]
	trieDir := trie.Dir(cfg.Store.Dir)

	md, err := os.ReadFile(trie.WinnersShardsManifestPath(trieDir))
	if err != nil {
		t.Fatalf("read winners shards manifest: %v", err)
	}
	var m trie.ShardManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatalf("decode winners shards manifest: %v", err)
	}
	// The manifest binds to the last checkpoint and counts what the winner file
	// actually holds; counts are self-consistent, never hardcoded.
	if m.Format != trie.WinnersShardsFormat || m.Height != last.To || m.TipHash != last.Manifest.TipHash {
		t.Fatalf("winners shards manifest = %+v, want format %s height %d tip %s",
			m, trie.WinnersShardsFormat, last.To, last.Manifest.TipHash)
	}
	if m.TrieHeight != int64(spendsTip-spendsFrom+1) {
		t.Fatalf("winners shards manifest trie height = %d, want %d", m.TrieHeight, spendsTip-spendsFrom+1)
	}
	winners, _, err := trie.LoadWinners(trieDir)
	if err != nil {
		t.Fatal(err)
	}
	if m.Count != len(winners) {
		t.Fatalf("shards manifest count = %d, winner file holds %d", m.Count, len(winners))
	}
	if m.Bits <= 0 || m.Bits > 16 {
		t.Fatalf("shards manifest bits = %d, outside sane range", m.Bits)
	}

	// Every winner is reachable through its hashed slot.
	for name, wantWinner := range winners {
		got, ok, err := trie.LookupWinner(trieDir, name)
		if err != nil || !ok || got != wantWinner {
			t.Errorf("LookupWinner(%q) = (%+v, %v, %v), want %+v", name, got, ok, err, wantWinner)
		}
	}

	// One shard file per occupied slot: the slim manifest carries no per-slot
	// list, so occupancy is read from the directory and must match the count.
	// The lookup loop above already verified every slot file against its own header.
	if got := countShardFiles(t, trie.WinnersShardsDir(trieDir)); got != m.Slots {
		t.Errorf("winner shard files = %d, manifest slots = %d", got, m.Slots)
	}

	// Delete the manifest and restart: the daemon must rebuild the shards from
	// the loaded winner map rather than fail or export nothing. The winner file
	// is left intact, so this also proves shard reconcile runs on a loaded
	// winner map.
	if err := os.Remove(trie.WinnersShardsManifestPath(trieDir)); err != nil {
		t.Fatal(err)
	}
	src2, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runToTip(New(cfg, lv.Logger, src2))

	if !trie.WinnersShardsBound(trieDir, last.To, int64(spendsTip-spendsFrom+1), last.Manifest.TipHash) {
		t.Fatal("rebuilt winners shards are not bound to the checkpoint")
	}
	got, ok, err := trie.LookupWinner(trieDir, spendsName)
	if err != nil || !ok {
		t.Fatalf("LookupWinner(%q) after rebuild = (%v, %v), want found", spendsName, ok, err)
	}
	if got != winners[spendsName] {
		t.Errorf("rebuilt lookup for %q = %+v, want %+v", spendsName, got, winners[spendsName])
	}
}

// TestRunWritesEntityShards runs the daemon over the spends fixture and pins
// that the sharded entity view lands in the trie directory: bound to the last
// checkpoint, self-consistent with entities.jsonl, every entity reachable
// through its hashed slot with the same rows, no unlisted file surviving in the
// shards directory, and a rebuild when the shard manifest is deleted.
func TestRunWritesEntityShards(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	want := scan.RangeDirName(spendsTip-2, spendsTip)
	runToTip := func(runner *Runner) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- runner.Run(ctx) }()
		deadline := time.After(15 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
				highestVerified(t, cfg.Store.Dir) >= spendsTip {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				return
			}
			select {
			case err := <-done:
				t.Fatalf("daemon stopped before the tip: %v", err)
			case <-time.After(20 * time.Millisecond):
			case <-deadline:
				t.Fatal("daemon did not reach the fixture tip")
			}
		}
	}

	// First run: scan the window; shard files and the manifest land in the trie
	// directory beside entities.jsonl.
	runToTip(New(cfg, lv.Logger, src))

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	last := ranges[len(ranges)-1]
	trieDir := trie.Dir(cfg.Store.Dir)

	md, err := os.ReadFile(trie.EntityShardsManifestPath(trieDir))
	if err != nil {
		t.Fatalf("read entity shards manifest: %v", err)
	}
	var m trie.ShardManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatalf("decode entity shards manifest: %v", err)
	}
	// The manifest binds to the last checkpoint; counts are self-consistent with
	// entities.jsonl, never hardcoded.
	if m.Format != trie.EntityShardsFormat || m.Height != last.To || m.TipHash != last.Manifest.TipHash {
		t.Fatalf("entity shards manifest = %+v, want format %s height %d tip %s",
			m, trie.EntityShardsFormat, last.To, last.Manifest.TipHash)
	}
	if m.TrieHeight != int64(spendsTip-spendsFrom+1) {
		t.Fatalf("entity shards manifest trie height = %d, want %d", m.TrieHeight, spendsTip-spendsFrom+1)
	}
	fileData, err := os.ReadFile(trie.EntitiesPath(trieDir))
	if err != nil {
		t.Fatal(err)
	}
	entities := make(map[string]trie.Entity)
	for dec := json.NewDecoder(bytes.NewReader(fileData)); dec.More(); {
		var e trie.Entity
		if err := dec.Decode(&e); err != nil {
			t.Fatalf("decode entities row: %v", err)
		}
		entities[e.Name] = e
	}
	if m.Count != len(entities) {
		t.Fatalf("shards manifest count = %d, entities file holds %d rows", m.Count, len(entities))
	}
	if m.Bits <= 0 || m.Bits > 16 {
		t.Fatalf("shards manifest bits = %d, outside sane range", m.Bits)
	}

	// Every entity is reachable through its hashed slot with the same rows.
	for name, wantEntity := range entities {
		got, ok, err := trie.LookupEntity(trieDir, name)
		if err != nil || !ok || !reflect.DeepEqual(got, wantEntity) {
			t.Errorf("LookupEntity(%q) = (%+v, %v, %v), want %+v", name, got, ok, err, wantEntity)
		}
	}

	// One shard file per occupied slot: the slim manifest carries no per-slot
	// list, so occupancy is read from the directory and must match the count.
	// The lookup loop above already verified every slot file against its own header.
	if got := countShardFiles(t, trie.EntityShardsDir(trieDir)); got != m.Slots {
		t.Errorf("entity shard files = %d, manifest slots = %d", got, m.Slots)
	}

	// Delete the manifest and restart: the daemon must rebuild the shards from
	// verified coverage rather than fail or export nothing. entities.jsonl is
	// left intact, so this also proves shard reconcile runs on loaded state.
	if err := os.Remove(trie.EntityShardsManifestPath(trieDir)); err != nil {
		t.Fatal(err)
	}
	src2, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runToTip(New(cfg, lv.Logger, src2))

	if !trie.EntityShardsBound(trieDir, last.To, int64(spendsTip-spendsFrom+1), last.Manifest.TipHash) {
		t.Fatal("rebuilt entity shards are not bound to the checkpoint")
	}
	for name, wantEntity := range entities {
		got, ok, err := trie.LookupEntity(trieDir, name)
		if err != nil || !ok || !reflect.DeepEqual(got, wantEntity) {
			t.Fatalf("LookupEntity(%q) after rebuild = (%+v, %v, %v), want %+v", name, got, ok, err, wantEntity)
		}
	}
}

const (
	// The spends fixture carries seven valued events, each declaring one content
	// source: ucberkeley's claim at 145151 and four of its updates, plus the
	// hayati and trylang claims. The two hashes are the sdhash sources of
	// ucberkeley's original claim and of one of its updates.
	contentFixtureHash = "5372741d5fe36fc3777bf8576e313086fe1cc377f6522a6c24ded2de9a3f593166e19288994027cd12e19a7aa4c82d5b"
	contentUpdateHash  = "ed6e02546aed61935753e2fbf7b8b50d2ef6f63835f9513afde3a29a10c7a355738035acf5d3a01840a139193e90d970"
	contentRows        = 7
)

// TestRunContentShardsStepBoundaryEquivalence runs the same fixture at two range
// depths -- a single range and several -- and compares the content shard bytes
// each run commits. Folding a range's rows into the cached set must land on
// exactly what a cold derivation over the whole coverage lands on, wherever the
// range boundaries fall; if the fold dropped or doubled a row at a boundary the
// two sets differ.
func TestRunContentShardsStepBoundaryEquivalence(t *testing.T) {
	lv, err := logging.New(logging.Config{Level: "error", Format: "json", Output: "stdout"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	shardsAt := func(depth int64) (string, *trie.ShardManifest) {
		t.Helper()
		cfg := fixtureConfig(t)
		cfg.Source.Dir = spendsDir
		cfg.Scan.Start = spendsFrom
		cfg.Scan.Depth = depth
		src, err := Source(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- New(cfg, lv.Logger, src).Run(ctx) }()
		deadline := time.After(15 * time.Second)
		for {
			if highestVerified(t, cfg.Store.Dir) >= spendsTip {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				break
			}
			select {
			case err := <-done:
				t.Fatalf("daemon stopped before the tip: %v", err)
			case <-time.After(20 * time.Millisecond):
			case <-deadline:
				t.Fatal("daemon did not reach the fixture tip")
			}
		}
		md, err := os.ReadFile(trie.ContentShardsManifestPath(trie.Dir(cfg.Store.Dir)))
		if err != nil {
			t.Fatalf("read content shards manifest: %v", err)
		}
		var m trie.ShardManifest
		if err := json.Unmarshal(md, &m); err != nil {
			t.Fatalf("decode content shards manifest: %v", err)
		}
		return cfg.Store.Dir, &m
	}

	singleDir, singleM := shardsAt(spendsTip - spendsFrom + 1) // one range: cold derivation
	foldedDir, foldedM := shardsAt(2)                          // several ranges: per-range fold
	if singleM.Count != contentRows || foldedM.Count != contentRows {
		t.Fatalf("content manifest counts = %d and %d, want %d", singleM.Count, foldedM.Count, contentRows)
	}
	if !reflect.DeepEqual(singleM, foldedM) {
		t.Errorf("manifests differ across step boundaries:\n%+v\n%+v", singleM, foldedM)
	}

	shardBytes := func(dir string) map[string][]byte {
		t.Helper()
		out := make(map[string][]byte)
		entries, err := os.ReadDir(trie.ContentShardsDir(trie.Dir(dir)))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			b, err := os.ReadFile(filepath.Join(trie.ContentShardsDir(trie.Dir(dir)), e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			out[e.Name()] = b
		}
		return out
	}
	single, folded := shardBytes(singleDir), shardBytes(foldedDir)
	if !reflect.DeepEqual(single, folded) {
		t.Errorf("content shard files differ across step boundaries: %d vs %d entries", len(single), len(folded))
	}

	// Both runs resolve the fixture's pointers from their own shard set.
	wantClaim := trie.ContentPointer{Kind: "sdhash", Hash: contentFixtureHash, Name: spendsName, ClaimID: spendsClaimID}
	wantUpdate := trie.ContentPointer{Kind: "sdhash", Hash: contentUpdateHash, Name: spendsName, ClaimID: spendsClaimID}
	for _, dir := range []string{singleDir, foldedDir} {
		if got, err := trie.LookupContent(trie.Dir(dir), contentFixtureHash); err != nil || len(got) != 1 || got[0] != wantClaim {
			t.Errorf("LookupContent(claim hash) in %s = (%+v, %v), want [%+v]", dir, got, err, wantClaim)
		}
		if got, err := trie.LookupContent(trie.Dir(dir), contentUpdateHash); err != nil || len(got) != 1 || got[0] != wantUpdate {
			t.Errorf("LookupContent(update hash) in %s = (%+v, %v), want [%+v]", dir, got, err, wantUpdate)
		}
	}
}

// TestRunWritesContentShards runs the daemon over the spends fixture and pins
// that the sharded content view lands in the trie directory: bound to the last
// checkpoint, every pointer the fixture's claim values declare reachable
// through LookupContent, one shard file per occupied slot matching the
// manifest's slot count, and a rebuild when the shard manifest is deleted. The
// rebuild also proves seed() refills raw values from each range's values.bin --
// event rows do not carry them, so without the refill the rebuilt shards would
// be empty.
func TestRunWritesContentShards(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	want := scan.RangeDirName(spendsTip-2, spendsTip)
	runToTip := func(runner *Runner) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- runner.Run(ctx) }()
		deadline := time.After(15 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
				highestVerified(t, cfg.Store.Dir) >= spendsTip {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				return
			}
			select {
			case err := <-done:
				t.Fatalf("daemon stopped before the tip: %v", err)
			case <-time.After(20 * time.Millisecond):
			case <-deadline:
				t.Fatal("daemon did not reach the fixture tip")
			}
		}
	}

	// First run: scan the window; pointer files and the manifest land in the
	// trie directory.
	runToTip(New(cfg, lv.Logger, src))

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	last := ranges[len(ranges)-1]
	trieDir := trie.Dir(cfg.Store.Dir)

	md, err := os.ReadFile(trie.ContentShardsManifestPath(trieDir))
	if err != nil {
		t.Fatalf("read content shards manifest: %v", err)
	}
	var m trie.ShardManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatalf("decode content shards manifest: %v", err)
	}
	// The manifest binds to the last checkpoint and counts what the pointer rows
	// actually hold.
	if m.Format != trie.ContentShardsFormat || m.Height != last.To || m.TipHash != last.Manifest.TipHash {
		t.Fatalf("content shards manifest = %+v, want format %s height %d tip %s",
			m, trie.ContentShardsFormat, last.To, last.Manifest.TipHash)
	}
	if m.TrieHeight != int64(spendsTip-spendsFrom+1) {
		t.Fatalf("content shards manifest trie height = %d, want %d", m.TrieHeight, spendsTip-spendsFrom+1)
	}
	if m.Count != contentRows {
		t.Fatalf("content manifest count = %d, want %d", m.Count, contentRows)
	}
	if m.Bits <= 0 || m.Bits > 16 {
		t.Fatalf("content manifest bits = %d, outside sane range", m.Bits)
	}

	// The fixture's claim and one of its updates are reachable through their
	// content hashes, each pointing at the same claim.
	wantClaim := trie.ContentPointer{Kind: "sdhash", Hash: contentFixtureHash, Name: spendsName, ClaimID: spendsClaimID}
	got, err := trie.LookupContent(trieDir, contentFixtureHash)
	if err != nil || len(got) != 1 || got[0] != wantClaim {
		t.Fatalf("LookupContent(claim hash) = (%+v, %v), want [%+v]", got, err, wantClaim)
	}
	wantUpdate := trie.ContentPointer{Kind: "sdhash", Hash: contentUpdateHash, Name: spendsName, ClaimID: spendsClaimID}
	got, err = trie.LookupContent(trieDir, contentUpdateHash)
	if err != nil || len(got) != 1 || got[0] != wantUpdate {
		t.Fatalf("LookupContent(update hash) = (%+v, %v), want [%+v]", got, err, wantUpdate)
	}
	unknown := "0000000000000000000000000000000000000000000000000000000000000000"
	if got, err := trie.LookupContent(trieDir, unknown); err != nil || len(got) != 0 {
		t.Errorf("LookupContent(unknown hash) = (%+v, %v), want no pointers", got, err)
	}

	// One shard file per occupied slot: the slim manifest carries no per-slot
	// list, so occupancy is read from the directory and must match the count.
	if got := countShardFiles(t, trie.ContentShardsDir(trieDir)); got != m.Slots {
		t.Errorf("content shard files = %d, manifest slots = %d", got, m.Slots)
	}

	// Delete the manifest and restart: the daemon must rebuild the shards from
	// the seeded coverage -- whose raw values seed() refilled from each range's
	// values.bin -- rather than fail or export nothing.
	if err := os.Remove(trie.ContentShardsManifestPath(trieDir)); err != nil {
		t.Fatal(err)
	}
	src2, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runToTip(New(cfg, lv.Logger, src2))

	if !trie.ContentShardsBound(trieDir, last.To, int64(spendsTip-spendsFrom+1), last.Manifest.TipHash) {
		t.Fatal("rebuilt content shards are not bound to the checkpoint")
	}
	got, err = trie.LookupContent(trieDir, contentFixtureHash)
	if err != nil || len(got) != 1 || got[0] != wantClaim {
		t.Fatalf("LookupContent(claim hash) after rebuild = (%+v, %v), want [%+v]", got, err, wantClaim)
	}
}

// TestRunWritesChannelShards proves the daemon wires the channel view through
// its commit window: the manifest lands bound to the checkpoint, an unknown
// channel reads as no rows, and a deleted manifest rebuilds on restart. The
// fixtures predate signed-value envelopes -- no fixture value names a channel
// -- so the view is empty here by era, not by defect; the row behavior itself
// is pinned in the trie package tests with synthetic envelopes.
func TestRunWritesChannelShards(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	want := scan.RangeDirName(spendsTip-2, spendsTip)
	runToTip := func(runner *Runner) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- runner.Run(ctx) }()
		deadline := time.After(15 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
				highestVerified(t, cfg.Store.Dir) >= spendsTip {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				return
			}
			select {
			case err := <-done:
				t.Fatalf("daemon stopped before the tip: %v", err)
			case <-time.After(20 * time.Millisecond):
			case <-deadline:
				t.Fatal("daemon did not reach the fixture tip")
			}
		}
	}

	// First run: scan the window; the channel manifest lands in the trie directory.
	runToTip(New(cfg, lv.Logger, src))

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	last := ranges[len(ranges)-1]
	trieDir := trie.Dir(cfg.Store.Dir)

	md, err := os.ReadFile(trie.ChannelShardsManifestPath(trieDir))
	if err != nil {
		t.Fatalf("read channel shards manifest: %v", err)
	}
	var m trie.ShardManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatalf("decode channel shards manifest: %v", err)
	}
	if m.Format != trie.ChannelShardsFormat || m.Height != last.To || m.TipHash != last.Manifest.TipHash {
		t.Fatalf("channel shards manifest = %+v, want format %s height %d tip %s",
			m, trie.ChannelShardsFormat, last.To, last.Manifest.TipHash)
	}
	if m.TrieHeight != int64(spendsTip-spendsFrom+1) {
		t.Fatalf("channel shards manifest trie height = %d, want %d", m.TrieHeight, spendsTip-spendsFrom+1)
	}
	// The fixture values predate signed envelopes: no row names a channel, so the
	// view is empty and honest rather than wrong.
	if m.Count != 0 || m.Slots != 0 {
		t.Fatalf("channel manifest count/slots = %d/%d, want 0/0 (fixture era has no signed values)", m.Count, m.Slots)
	}
	if got := countShardFiles(t, trie.ChannelShardsDir(trieDir)); got != m.Slots {
		t.Errorf("channel shard files = %d, manifest slots = %d", got, m.Slots)
	}

	unknown := "0000000000000000000000000000000000000000000000000000000000000000"
	if got, err := trie.LookupChannel(trieDir, unknown); err != nil || len(got) != 0 {
		t.Errorf("LookupChannel(unknown channel) = (%+v, %v), want no pointers", got, err)
	}

	// Delete the manifest and restart: the daemon must rebuild the shards from
	// the seeded coverage rather than fail or export nothing.
	if err := os.Remove(trie.ChannelShardsManifestPath(trieDir)); err != nil {
		t.Fatal(err)
	}
	src2, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runToTip(New(cfg, lv.Logger, src2))

	if !trie.ChannelShardsBound(trieDir, last.To, int64(spendsTip-spendsFrom+1), last.Manifest.TipHash) {
		t.Fatal("rebuilt channel shards are not bound to the checkpoint")
	}
	md, err = os.ReadFile(trie.ChannelShardsManifestPath(trieDir))
	if err != nil {
		t.Fatalf("read rebuilt channel shards manifest: %v", err)
	}
	var rebuilt trie.ShardManifest
	if err := json.Unmarshal(md, &rebuilt); err != nil {
		t.Fatalf("decode rebuilt channel shards manifest: %v", err)
	}
	if rebuilt.Count != 0 || rebuilt.Slots != 0 {
		t.Errorf("rebuilt channel manifest count/slots = %d/%d, want 0/0", rebuilt.Count, rebuilt.Slots)
	}
}

// TestRunWritesNameShards pins that the daemon commits the name directory on each
// range and rebuilds it from verified coverage when its manifest is missing. The
// fixture claims ucberkeley-vHUDJ4w4GHg at 145151 and updates it under the same
// claim id through the tip, so the directory keeps one row at the newest height.
func TestRunWritesNameShards(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	want := scan.RangeDirName(spendsTip-2, spendsTip)
	runToTip := func(runner *Runner) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- runner.Run(ctx) }()
		deadline := time.After(15 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
				highestVerified(t, cfg.Store.Dir) >= spendsTip {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				return
			}
			select {
			case err := <-done:
				t.Fatalf("daemon stopped before the tip: %v", err)
			case <-time.After(20 * time.Millisecond):
			case <-deadline:
				t.Fatal("daemon did not reach the fixture tip")
			}
		}
	}

	// First run: scan the window; the name directory manifest lands in the trie
	// directory.
	runToTip(New(cfg, lv.Logger, src))

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	last := ranges[len(ranges)-1]
	trieDir := trie.Dir(cfg.Store.Dir)

	md, err := os.ReadFile(trie.NameShardsManifestPath(trieDir))
	if err != nil {
		t.Fatalf("read name shards manifest: %v", err)
	}
	var m trie.NameShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatalf("decode name shards manifest: %v", err)
	}
	if m.Format != trie.NameShardsFormat || m.Height != last.To || m.TipHash != last.Manifest.TipHash {
		t.Fatalf("name shards manifest = %+v, want format %s height %d tip %s",
			m, trie.NameShardsFormat, last.To, last.Manifest.TipHash)
	}
	if m.TrieHeight != int64(spendsTip-spendsFrom+1) {
		t.Fatalf("name shards manifest trie height = %d, want %d", m.TrieHeight, spendsTip-spendsFrom+1)
	}
	if m.Count < 1 || m.Chunks < 1 || len(m.Boundaries) != m.Chunks {
		t.Fatalf("name manifest count/chunks/boundaries = %d/%d/%d, want rows and chunks with one boundary each",
			m.Count, m.Chunks, len(m.Boundaries))
	}
	if got := countShardFiles(t, trie.NameShardsDir(trieDir)); got != m.Chunks {
		t.Errorf("name chunk files = %d, manifest chunks = %d", got, m.Chunks)
	}

	// The claim at 145151 and its updates through the tip share a claim id: one row
	// at the newest height, found under any query casing.
	const name = "ucberkeley-vHUDJ4w4GHg"
	const claimID = "aabf0146c1523b4319ed74f062263225db62e086"
	for _, query := range []string{name, strings.ToUpper(name)} {
		got, err := trie.LookupNames(trieDir, query)
		if err != nil || len(got) != 1 || got[0].Name != name || got[0].ClaimID != claimID || got[0].Height != spendsTip {
			t.Errorf("LookupNames(%q) = (%+v, %v), want one row at height %d", query, got, err, spendsTip)
		}
	}

	if got, err := trie.LookupNames(trieDir, "zz-no-such"); err != nil || len(got) != 0 {
		t.Errorf("LookupNames(zz-no-such) = (%+v, %v), want no rows", got, err)
	}

	// Delete the manifest and restart: the daemon must rebuild the directory from
	// the seeded coverage rather than fail or export nothing.
	if err := os.Remove(trie.NameShardsManifestPath(trieDir)); err != nil {
		t.Fatal(err)
	}
	src2, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runToTip(New(cfg, lv.Logger, src2))

	if !trie.NameShardsBound(trieDir, last.To, int64(spendsTip-spendsFrom+1), last.Manifest.TipHash) {
		t.Fatal("rebuilt name directory is not bound to the checkpoint")
	}
	md, err = os.ReadFile(trie.NameShardsManifestPath(trieDir))
	if err != nil {
		t.Fatalf("read rebuilt name shards manifest: %v", err)
	}
	var rebuilt trie.NameShardsManifest
	if err := json.Unmarshal(md, &rebuilt); err != nil {
		t.Fatalf("decode rebuilt name shards manifest: %v", err)
	}
	if rebuilt.Count != m.Count || rebuilt.Chunks != m.Chunks {
		t.Errorf("rebuilt name manifest count/chunks = %d/%d, want %d/%d", rebuilt.Count, rebuilt.Chunks, m.Count, m.Chunks)
	}
	got, err := trie.LookupNames(trieDir, name)
	if err != nil || len(got) != 1 || got[0].Height != spendsTip {
		t.Errorf("LookupNames after rebuild = (%+v, %v), want one row at height %d", got, err, spendsTip)
	}
}

// flakySource fails RawBlockAt at chosen heights a bounded number of times and
// delegates otherwise. It exists to exercise the daemon's retry path.
type flakySource struct {
	source.BlockSource
	remaining map[int64]int
}

func (f *flakySource) RawBlockAt(ctx context.Context, height int64) ([]byte, string, error) {
	if n := f.remaining[height]; n > 0 {
		f.remaining[height] = n - 1
		return nil, "", fmt.Errorf("flaky source: block %d", height)
	}
	return f.BlockSource.RawBlockAt(ctx, height)
}

// TestRunReSeedsAfterFailedRange pins that a failed range retries with the
// spend state it started from. Block 145158 fails once inside the second range
// (145155..145158), after block 145157 has already resolved the spend of the
// claim created in the first range. The retry must still report that spend: an
// attempt that consumed spend state for a pre-range claim and then failed
// leaves that state gone unless the daemon re-seeds before retrying, and the
// event log loses a row silently. Completeness is pinned by the total: the
// whole window holds eleven events.
func TestRunReSeedsAfterFailedRange(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom
	fixtureSrc, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	src := &flakySource{BlockSource: fixtureSrc, remaining: map[int64]int{145158: 1}}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	want := scan.RangeDirName(spendsTip-2, spendsTip)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- New(cfg, lv.Logger, src).Run(ctx) }()
	deadline := time.After(15 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
			highestVerified(t, cfg.Store.Dir) >= spendsTip {
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon stopped before the tip: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("daemon did not reach the fixture tip")
		}
	}

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}

	// The creation's txid, read back from the verified ranges.
	createTxID := ""
	total := 0
	var secondEvents []chain.Event
	for _, rg := range ranges {
		events, err := scan.ReadEvents(rg.Dir)
		if err != nil {
			t.Fatal(err)
		}
		total += len(events)
		for _, ev := range events {
			if ev.Height == spendsFrom && ev.ClaimID == spendsClaimID {
				createTxID = ev.TxID
			}
		}
		if rg.From == spendsFrom+4 {
			secondEvents = events
		}
	}
	if createTxID == "" {
		t.Fatal("no creation row for the spent claim in verified ranges")
	}
	if total != 11 {
		t.Fatalf("total verified events = %d, want 11: the retried range lost rows", total)
	}

	found := false
	for _, ev := range secondEvents {
		if ev.Op == claim.OpClaimSpend && ev.ClaimID == spendsClaimID && ev.TxID == createTxID {
			found = true
		}
	}
	if !found {
		t.Fatalf("retried range has no spend of the pre-range creation (%s)", createTxID)
	}
}

// TestRunWritesUriShards pins the uri view's place in the commit window: every run
// commits its manifest bound to the checkpoint, an empty set leaves no slot files,
// and a deleted manifest is rebuilt at startup from verified coverage. The fixtures
// carry no source urls -- measured across every era sampled -- so rows stay zero;
// row flow through these same call sites is pinned in internal/trie.
func TestRunWritesUriShards(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	want := scan.RangeDirName(spendsTip-2, spendsTip)
	runToTip := func(runner *Runner) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- runner.Run(ctx) }()
		deadline := time.After(15 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(cfg.Store.Dir, want)); err == nil &&
				highestVerified(t, cfg.Store.Dir) >= spendsTip {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				return
			}
			select {
			case err := <-done:
				t.Fatalf("daemon stopped before the tip: %v", err)
			case <-time.After(20 * time.Millisecond):
			case <-deadline:
				t.Fatal("daemon did not reach the fixture tip")
			}
		}
	}

	runToTip(New(cfg, lv.Logger, src))

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	last := ranges[len(ranges)-1]
	trieDir := trie.Dir(cfg.Store.Dir)

	readManifest := func() trie.ShardManifest {
		md, err := os.ReadFile(trie.UriShardsManifestPath(trieDir))
		if err != nil {
			t.Fatalf("read uri shards manifest: %v", err)
		}
		var m trie.ShardManifest
		if err := json.Unmarshal(md, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	m := readManifest()
	if m.Format != trie.UriShardsFormat || m.Height != last.To || m.TipHash != last.Manifest.TipHash {
		t.Errorf("manifest = %+v, want format %s height %d tip %s", m, trie.UriShardsFormat, last.To, last.Manifest.TipHash)
	}
	if m.Count != 0 || m.Slots != 0 {
		t.Errorf("manifest count = %d slots = %d, want zero: fixtures carry no source urls", m.Count, m.Slots)
	}
	if entries, err := os.ReadDir(trie.UriShardsDir(trieDir)); err == nil && len(entries) != 0 {
		t.Errorf("uri shards dir holds %d files for an empty set, want none", len(entries))
	}

	// Delete the manifest and run again: startup reconcile rebuilds it bound to the
	// same checkpoint instead of failing or leaving the view stale.
	if err := os.Remove(trie.UriShardsManifestPath(trieDir)); err != nil {
		t.Fatal(err)
	}
	runToTip(New(cfg, lv.Logger, src))
	m2 := readManifest()
	if m2.Format != trie.UriShardsFormat || m2.Height != last.To || m2.TipHash != last.Manifest.TipHash || m2.Count != 0 {
		t.Errorf("rebuilt manifest = %+v, want the same binding and zero rows", m2)
	}
}

// corruptSource truncates the block at one height a bounded number of times,
// so extraction fails mid-window after earlier blocks have been processed.
// Fetch-phase failures consume no spend state; this exercises the reseed path
// that a processing failure leaves exposed.
type corruptSource struct {
	source.BlockSource
	remaining map[int64]int
}

func (c *corruptSource) RawBlockAt(ctx context.Context, height int64) ([]byte, string, error) {
	raw, hash, err := c.BlockSource.RawBlockAt(ctx, height)
	if err != nil {
		return nil, "", err
	}
	if n := c.remaining[height]; n > 0 {
		c.remaining[height] = n - 1
		return raw[:len(raw)-1], hash, nil
	}
	return raw, hash, nil
}

// TestRunReSeedsAfterProcessingFailure pins that a mid-window processing failure
// reseeds from the ranges the run committed itself. The claim is created in the
// first range (145151..145154) and spent at 145157; block 145158 fails once
// during extraction, after 145157 already consumed that outpoint. The retry must
// still report the spend: reseeding only from the startup range list misses the
// claim the run created, and the spend silently leaves the event log.
func TestRunReSeedsAfterProcessingFailure(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Source.Dir = spendsDir
	cfg.Scan.Start = spendsFrom
	fixtureSrc, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	src := &corruptSource{BlockSource: fixtureSrc, remaining: map[int64]int{145158: 1}}
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- New(cfg, lv.Logger, src).Run(ctx) }()
	deadline := time.After(15 * time.Second)
	for {
		if highestVerified(t, cfg.Store.Dir) >= spendsTip {
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon stopped before the tip: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("daemon did not reach the fixture tip")
		}
	}

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	createTxID := ""
	total := 0
	var secondEvents []chain.Event
	for _, rg := range ranges {
		events, err := scan.ReadEvents(rg.Dir)
		if err != nil {
			t.Fatal(err)
		}
		total += len(events)
		for _, ev := range events {
			if ev.Height == spendsFrom && ev.ClaimID == spendsClaimID {
				createTxID = ev.TxID
			}
		}
		if rg.From == spendsFrom+4 {
			secondEvents = events
		}
	}
	if createTxID == "" {
		t.Fatal("no creation row for the spent claim in verified ranges")
	}
	if total != 11 {
		t.Fatalf("total verified events = %d, want 11: the retried range lost rows", total)
	}
	found := false
	for _, ev := range secondEvents {
		if ev.Op == claim.OpClaimSpend && ev.ClaimID == spendsClaimID && ev.TxID == createTxID {
			found = true
		}
	}
	if !found {
		t.Fatal("spend of the run-created claim is missing from the retried range")
	}
}
