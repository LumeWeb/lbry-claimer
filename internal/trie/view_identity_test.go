package trie

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/source"
)

// The identity comparisons bind both sides with the same manifest values: the
// writers record whatever they are handed, so sharing these constants isolates
// the view bytes from checkpoint bookkeeping.
const (
	identityHeight     = int64(145161)
	identityTrieHeight = int64(10)
	identityTipHash    = "identity-tip-hash"
)

// fixtureBatches scans both bundled fixtures into height-ordered batches, the
// way the daemon feeds ranges: each window is scanned by one scanner per
// fixture (so spend state carries across windows), written to a range directory,
// and read back with values refilled exactly as production does. The batches are
// what the incremental entry points consume one at a time; their union is what
// the cold writers consume in one call.
func fixtureBatches(t *testing.T) [][]chain.Event {
	t.Helper()
	fixtures := []struct {
		path    string
		windows [][2]int64
	}{
		{"../source/testdata/blocks", [][2]int64{{145000, 145005}, {145006, 145010}}},
		{"../source/testdata/spends", [][2]int64{{145151, 145156}, {145157, 145161}}},
	}
	var batches [][]chain.Event
	for _, f := range fixtures {
		src, err := source.NewFixture(f.path)
		if err != nil {
			t.Fatalf("fixture %s: %v", f.path, err)
		}
		sc := scan.New(src)
		root := t.TempDir()
		for _, w := range f.windows {
			res, err := sc.Scan(context.Background(), w[0], w[1])
			if err != nil {
				t.Fatalf("scan %s %d-%d: %v", f.path, w[0], w[1], err)
			}
			dir := filepath.Join(root, fmt.Sprintf("%d-%d", w[0], w[1]))
			if _, err := scan.Write(dir, res); err != nil {
				t.Fatalf("write range %s %d-%d: %v", f.path, w[0], w[1], err)
			}
			ev, err := scan.ReadEvents(dir)
			if err != nil {
				t.Fatalf("read events %s %d-%d: %v", f.path, w[0], w[1], err)
			}
			if err := scan.FillEventValues(dir, ev); err != nil {
				t.Fatalf("fill values %s %d-%d: %v", f.path, w[0], w[1], err)
			}
			batches = append(batches, ev)
		}
	}
	total := 0
	for _, b := range batches {
		total += len(b)
	}
	if total == 0 {
		t.Fatal("fixtures produced no events")
	}
	return batches
}

func concatEvents(batches [][]chain.Event) []chain.Event {
	var out []chain.Event
	for _, b := range batches {
		out = append(out, b...)
	}
	return out
}

// snapshotDir maps every relative path under root to its bytes. Every file the
// two paths produce -- slot files, writer state, manifests, flat views -- is
// compared by exact bytes; nothing is excluded.
func snapshotDir(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		out[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return out
}

func assertSameBytes(t *testing.T, what string, want, got map[string][]byte) {
	t.Helper()
	var wantKeys, gotKeys []string
	for k := range want {
		wantKeys = append(wantKeys, k)
	}
	for k := range got {
		gotKeys = append(gotKeys, k)
	}
	sort.Strings(wantKeys)
	sort.Strings(gotKeys)
	if fmt.Sprint(wantKeys) != fmt.Sprint(gotKeys) {
		t.Fatalf("%s: file sets differ:\nincremental: %v\ncold:       %v", what, wantKeys, gotKeys)
	}
	for _, k := range wantKeys {
		if !bytes.Equal(want[k], got[k]) {
			t.Fatalf("%s: %s differs\nincremental: %s\ncold:       %s",
				what, k, truncate(string(want[k])), truncate(string(got[k])))
		}
	}
}

func truncate(s string) string {
	if len(s) > 400 {
		return s[:400] + "..."
	}
	return s
}

// TestIncrementalViewsMatchColdRewrite folds every verified batch through each
// view's incremental entry point, one range at a time, and writes the same view
// cold from the union of those batches. Every file both paths produce must be
// byte-identical: slot files, writer state, manifests, and the flat winners and
// entities views. The fixtures carry claims, updates, spends, channels, tokens,
// names, uris, and content sources across four windows, so folds see names
// declared in one window updated or spent in a later one -- exactly the cross-
// range cases a per-range fold can get wrong.
func TestIncrementalViewsMatchColdRewrite(t *testing.T) {
	batches := fixtureBatches(t)
	all := concatEvents(batches)

	// winnersWinners is synthetic: winner derivation from trie nodes belongs to
	// the daemon and is pinned by its own tests; here the shard mechanics are what
	// must agree, so both sides fold the same map.
	winnerMap := map[string]Winner{
		fixtureName: {Name: fixtureName, ClaimID: fixtureClaim, TxID: "aa11", Vout: 0, Amount: 100000000},
		"zephyr":    {Name: "zephyr", ClaimID: "bb22", TxID: "cc33", Vout: 1, Amount: 50000000},
		"alpha":     {Name: "alpha", ClaimID: "dd44", TxID: "ee55", Vout: 0, Amount: 25000000},
	}

	runIdentity(t, "content", batches, func(dirA string) {
		for _, ev := range batches {
			if _, err := MergeContentShards(dirA, ContentRowsFrom(ev), identityHeight, identityTrieHeight, identityTipHash); err != nil {
				t.Fatalf("merge content: %v", err)
			}
		}
	}, func(dirB string) {
		if _, err := WriteContentShards(dirB, all, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("write content: %v", err)
		}
	})

	runIdentity(t, "token", batches, func(dirA string) {
		for _, ev := range batches {
			if _, err := MergeTokenShards(dirA, TokenRowsFrom(ev), identityHeight, identityTrieHeight, identityTipHash); err != nil {
				t.Fatalf("merge token: %v", err)
			}
		}
	}, func(dirB string) {
		if _, err := WriteTokenShards(dirB, all, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("write token: %v", err)
		}
	})

	runIdentity(t, "channel", batches, func(dirA string) {
		keys := map[string][]ChannelKey{}
		for _, ev := range batches {
			MergeChannelKeys(keys, ChannelKeysFrom(ev))
			rows, _ := ChannelRowsFrom(ev, keys)
			if _, err := MergeChannelShards(dirA, rows, identityHeight, identityTrieHeight, identityTipHash); err != nil {
				t.Fatalf("merge channel: %v", err)
			}
		}
	}, func(dirB string) {
		if _, err := WriteChannelShards(dirB, all, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("write channel: %v", err)
		}
	})

	runIdentity(t, "name", batches, func(dirA string) {
		for _, ev := range batches {
			if _, err := MergeNameShards(dirA, NameRowsFrom(ev), identityHeight, identityTrieHeight, identityTipHash); err != nil {
				t.Fatalf("merge name: %v", err)
			}
		}
	}, func(dirB string) {
		if _, err := WriteNameShards(dirB, all, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("write name: %v", err)
		}
	})

	runIdentity(t, "uri", batches, func(dirA string) {
		for _, ev := range batches {
			if _, err := MergeURIShards(dirA, URIRowsFrom(ev), identityHeight, identityTrieHeight, identityTipHash); err != nil {
				t.Fatalf("merge uri: %v", err)
			}
		}
	}, func(dirB string) {
		if _, err := WriteURIShards(dirB, all, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("write uri: %v", err)
		}
	})

	runIdentity(t, "entities", batches, func(dirA string) {
		owners := map[string]string{}
		for _, ev := range batches {
			updates := EntityUpdates(ev, owners)
			if _, err := MergeEntityShards(dirA, updates, winnerMap, identityHeight, identityTrieHeight, identityTipHash); err != nil {
				t.Fatalf("merge entity: %v", err)
			}
		}
		if _, err := WriteEntitiesFile(dirA, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("write entities file: %v", err)
		}
	}, func(dirB string) {
		if _, _, err := WriteEntityViews(dirB, all, winnerMap, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("write entity views: %v", err)
		}
	})

	runIdentity(t, "winners shards and file", batches, func(dirA string) {
		// Fold the winner map in two halves: the first fold occupies some slots,
		// the second folds the rest into theirs. The union must equal what one
		// full-map commit writes.
		names := make([]string, 0, len(winnerMap))
		for n := range winnerMap {
			names = append(names, n)
		}
		sort.Strings(names)
		half := len(names) / 2
		fold := func(ns []string) map[string]WinnerDelta {
			deltas := make(map[string]WinnerDelta, len(ns))
			for _, n := range ns {
				deltas[n] = WinnerDelta{Name: n, Winner: winnerMap[n], Present: true}
			}
			return deltas
		}
		if _, err := MergeWinnersShards(dirA, fold(names[:half]), identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("merge winners half 1: %v", err)
		}
		if _, err := MergeWinnersShards(dirA, fold(names[half:]), identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("merge winners half 2: %v", err)
		}
		if _, err := WriteWinnersFile(dirA, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("write winners file: %v", err)
		}
	}, func(dirB string) {
		if _, err := WriteWinnersShards(dirB, winnerMap, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("write winners shards: %v", err)
		}
		if _, err := WriteWinners(dirB, winnerMap, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatalf("write winners: %v", err)
		}
	})
}

func runIdentity(t *testing.T, name string, batches [][]chain.Event, incr func(string), cold func(string)) {
	t.Run(name, func(t *testing.T) {
		dirA := t.TempDir()
		dirB := t.TempDir()
		incr(dirA)
		cold(dirB)
		a, b := snapshotDir(t, dirA), snapshotDir(t, dirB)
		if len(a) == 0 {
			t.Fatalf("%s: incremental path produced no files", name)
		}
		assertSameBytes(t, name, a, b)
	})
}

// TestMergeFoldIsIdempotentAndConvergesToCold pins two properties the daemon's
// crash window depends on. First, re-folding a batch whose rows are already on
// disk leaves every byte unchanged: a range processed twice -- after a kill
// between the index fold and the checkpoint save -- must not duplicate rows.
// Second, the full-rewrite writer run over the merged state reproduces exactly
// the same bytes the folds produced, so a fallback rewrite never changes what
// readers see. Both properties were violated by earlier merge implementations
// (entity records duplicated, superseded name rows kept) and are asserted here
// against the current ones; against pre-change code these entry points did not
// exist, so the test cannot run in-process there -- stated plainly in the report.
func TestMergeFoldIsIdempotentAndConvergesToCold(t *testing.T) {
	batches := fixtureBatches(t)
	all := concatEvents(batches)
	last := batches[len(batches)-1]

	t.Run("content", func(t *testing.T) {
		dir := t.TempDir()
		for _, ev := range batches {
			if _, err := MergeContentShards(dir, ContentRowsFrom(ev), identityHeight, identityTrieHeight, identityTipHash); err != nil {
				t.Fatal(err)
			}
		}
		before := snapshotDir(t, dir)
		if _, err := MergeContentShards(dir, ContentRowsFrom(last), identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		assertSameBytes(t, "content re-fold", before, snapshotDir(t, dir))
		if _, err := WriteContentShards(dir, all, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		assertSameBytes(t, "content convergence", before, snapshotDir(t, dir))
	})

	t.Run("name", func(t *testing.T) {
		dir := t.TempDir()
		for _, ev := range batches {
			if _, err := MergeNameShards(dir, NameRowsFrom(ev), identityHeight, identityTrieHeight, identityTipHash); err != nil {
				t.Fatal(err)
			}
		}
		before := snapshotDir(t, dir)
		if _, err := MergeNameShards(dir, NameRowsFrom(last), identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		assertSameBytes(t, "name re-fold", before, snapshotDir(t, dir))
		if _, err := WriteNameShards(dir, all, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		assertSameBytes(t, "name convergence", before, snapshotDir(t, dir))
	})

	t.Run("entities", func(t *testing.T) {
		dir := t.TempDir()
		owners := map[string]string{}
		var lastUpdates map[string]map[string][]chain.Event
		for _, ev := range batches {
			lastUpdates = EntityUpdates(ev, owners)
			if _, err := MergeEntityShards(dir, lastUpdates, nil, identityHeight, identityTrieHeight, identityTipHash); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := WriteEntitiesFile(dir, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		before := snapshotDir(t, dir)
		if _, err := MergeEntityShards(dir, lastUpdates, nil, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		if _, err := WriteEntitiesFile(dir, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		assertSameBytes(t, "entities re-fold", before, snapshotDir(t, dir))
		if _, _, err := WriteEntityViews(dir, all, nil, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		assertSameBytes(t, "entities convergence", before, snapshotDir(t, dir))
	})

	t.Run("winners shards and file", func(t *testing.T) {
		dir := t.TempDir()
		winnerMap := map[string]Winner{
			fixtureName: {Name: fixtureName, ClaimID: fixtureClaim, TxID: "aa11", Vout: 0, Amount: 100000000},
			"zephyr":    {Name: "zephyr", ClaimID: "bb22", TxID: "cc33", Vout: 1, Amount: 50000000},
		}
		deltas := make(map[string]WinnerDelta, len(winnerMap))
		for n, w := range winnerMap {
			deltas[n] = WinnerDelta{Name: n, Winner: w, Present: true}
		}
		if _, err := MergeWinnersShards(dir, deltas, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		if _, err := WriteWinnersFile(dir, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		before := snapshotDir(t, dir)
		if _, err := MergeWinnersShards(dir, deltas, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		if _, err := WriteWinnersFile(dir, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		assertSameBytes(t, "winners re-fold", before, snapshotDir(t, dir))
		if _, err := WriteWinnersShards(dir, winnerMap, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		if _, err := WriteWinners(dir, winnerMap, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		assertSameBytes(t, "winners convergence", before, snapshotDir(t, dir))
	})
}

// TestMergeRefusesUnusableState pins the fallback contract: a writer state the
// incremental path cannot vouch for fails with ErrShardStateUnusable instead of
// producing wrong counts or silently dropping rows. Legacy-shaped state (plain
// sha strings, no counts) over existing slot files, a corrupt slot file, and a
// recorded-but-missing slot all refuse; the daemon's callers turn each refusal
// into one full rewrite from verified coverage.
func TestMergeRefusesUnusableState(t *testing.T) {
	rows := []ContentPointer{
		{Kind: "sdhash", Hash: "1111111111111111111111111111111111111111111111111111111111111111", Name: "alpha", ClaimID: "aa"},
		{Kind: "sdhash", Hash: "2222222266222222222222222222222222222222222222222222222222222222", Name: "beta", ClaimID: "bb"},
	}

	t.Run("legacy-shaped state over slot files", func(t *testing.T) {
		dir := t.TempDir()
		v := contentShardView(dir)
		if err := os.MkdirAll(v.shardDir, 0o755); err != nil {
			t.Fatal(err)
		}
		grouped := groupShards(rows, v.domain, v.bits, func(p ContentPointer) string { return p.Hash })
		for slot, slotRows := range grouped {
			file := shardFileName(v.bits, slot)
			data, sha, err := renderSlotFile(v, slotRows, func(p ContentPointer) string { return p.Hash })
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(v.shardDir, file), data, 0o644); err != nil {
				t.Fatal(err)
			}
			// Legacy shape: the sha as a bare string, no count record.
			legacy := fmt.Sprintf("{%q: %q}", fmt.Sprint(slot), sha)
			if err := os.WriteFile(v.state, []byte(legacy), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		_, err := MergeContentShards(dir, rows, identityHeight, identityTrieHeight, identityTipHash)
		if !errors.Is(err, ErrShardStateUnusable) {
			t.Fatalf("merge content over legacy state = %v, want ErrShardStateUnusable", err)
		}
	})

	t.Run("corrupt touched slot file", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := MergeContentShards(dir, rows, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		v := contentShardView(dir)
		grouped := groupShards(rows, v.domain, v.bits, func(p ContentPointer) string { return p.Hash })
		for slot := range grouped {
			file := shardFileName(v.bits, slot)
			// Garbage body: the self-descriptor no longer matches the bytes.
			if err := os.WriteFile(filepath.Join(v.shardDir, file), []byte("tampered\nnot-a-header\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		_, err := MergeContentShards(dir, rows, identityHeight, identityTrieHeight, identityTipHash)
		if !errors.Is(err, ErrShardStateUnusable) {
			t.Fatalf("merge content over corrupt slot = %v, want ErrShardStateUnusable", err)
		}
	})

	t.Run("recorded slot missing from disk", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := MergeContentShards(dir, rows, identityHeight, identityTrieHeight, identityTipHash); err != nil {
			t.Fatal(err)
		}
		v := contentShardView(dir)
		entries, err := os.ReadDir(v.shardDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 0 {
			t.Fatal("no slot files written")
		}
		// Remove one recorded slot; a later fold must refuse rather than fold
		// from nothing and undercount.
		for _, e := range entries {
			if err := os.Remove(filepath.Join(v.shardDir, e.Name())); err != nil {
				t.Fatal(err)
			}
		}
		_, err = MergeContentShards(dir, rows[:1], identityHeight, identityTrieHeight, identityTipHash)
		if !errors.Is(err, ErrShardStateUnusable) {
			t.Fatalf("merge content over missing slot = %v, want ErrShardStateUnusable", err)
		}
	})
}
