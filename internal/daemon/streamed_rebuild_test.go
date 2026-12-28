package daemon

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/index"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/source"
	"go.lumeweb.com/lbry-claimer/internal/trie"
	"go.uber.org/zap"
)

// TestStreamedRebuildsMatchCoverageRewrites pins each bounded rebuild path to the
// bytes a whole-coverage rewrite produces. The entities subtest also proves the
// streamed path took effect: a staged refold swaps in bound shard state, while an
// accumulating rewrite leaves it unusable.
func TestStreamedRebuildsMatchCoverageRewrites(t *testing.T) {
	const blocksDir = "../source/testdata/blocks"

	t.Run("index rebuild folds ranges through Update", func(t *testing.T) {
		store := t.TempDir()
		ranges := writeFixtureRanges(t, store, blocksDir, [][2]int64{{145000, 145004}, {145005, 145010}})
		all := coverageOf(t, ranges)

		// The oracle is the cold build over the union of the same events: what
		// the whole-log rewrite produced.
		oracle := t.TempDir()
		if _, err := index.Build(oracle, all); err != nil {
			t.Fatalf("cold-build oracle index: %v", err)
		}

		cfg := fixtureConfig(t)
		cfg.Store.Dir = store
		r := New(cfg, zap.NewNop(), nil)
		r.initViewState()
		if err := r.seed(ranges, ranges[len(ranges)-1].To+1); err != nil {
			t.Fatalf("seed over fixture ranges: %v", err)
		}
		compareTrees(t, index.Dir(store), oracle, "streamed index rebuild vs cold build")
	})

	t.Run("entities rewrite refolds shards and matches whole-coverage write", func(t *testing.T) {
		store := t.TempDir()
		ranges := writeFixtureRanges(t, store, spendsDir, [][2]int64{{spendsFrom, 145156}, {145157, spendsTip}})
		all := coverageOf(t, ranges)
		last := ranges[len(ranges)-1]
		height, tipHash := last.To, last.Manifest.TipHash

		// The oracle is the whole-coverage rewrite: the bytes the accumulating
		// path produced from the full event log.
		oracle := t.TempDir()
		winners := map[string]trie.Winner{}
		om, err := trie.WriteEntities(oracle, all, winners, height, 0, tipHash)
		if err != nil {
			t.Fatalf("write entities oracle: %v", err)
		}

		cfg := fixtureConfig(t)
		cfg.Store.Dir = store
		r := New(cfg, zap.NewNop(), nil)
		r.initViewState()
		ct, err := trie.Open(t.TempDir()) // empty claim trie: binds trie height 0
		if err != nil {
			t.Fatalf("open claim trie: %v", err)
		}
		defer ct.Close()
		r.ct = ct

		em, err := r.rewriteEntities(height, tipHash)
		if err != nil {
			t.Fatalf("rewrite entities: %v", err)
		}
		if *em != *om {
			t.Fatalf("entities manifest streamed %+v, oracle %+v", *em, *om)
		}
		compareFile(t, trie.EntitiesPath(trie.Dir(store)), trie.EntitiesPath(oracle), "entities.jsonl")
		compareFile(t, trie.EntitiesManifestPath(trie.Dir(store)), trie.EntitiesManifestPath(oracle), "entities manifest")

		// Distinguishing assertions: the streamed rewrite swaps a bound shard set
		// into place and repairs the writer state whose absence triggered it. An
		// accumulating rewrite leaves that state untouched: shards unbound, and a
		// lookup finds no slots to resolve against.
		if !trie.EntityShardsBound(trie.Dir(store), height, 0, tipHash) {
			t.Fatal("entity shards unbound after rewrite; the accumulating path would leave them unusable")
		}
		ent, found, err := trie.LookupEntity(trie.Dir(store), spendsName)
		if err != nil {
			t.Fatalf("lookup entity %q: %v", spendsName, err)
		}
		if !found || ent.Name != spendsName || len(ent.Claims) == 0 {
			t.Fatalf("entity lookup for %q after rewrite = %+v (found=%v); the accumulating path leaves no readable slots", spendsName, ent, found)
		}
	})

	t.Run("entity views rewrite matches whole-coverage write", func(t *testing.T) {
		store := t.TempDir()
		ranges := writeFixtureRanges(t, store, spendsDir, [][2]int64{{spendsFrom, 145156}, {145157, spendsTip}})
		all := coverageOf(t, ranges)
		last := ranges[len(ranges)-1]
		height, tipHash := last.To, last.Manifest.TipHash

		oracle := t.TempDir()
		winners := map[string]trie.Winner{}
		om, osm, err := trie.WriteEntityViews(oracle, all, winners, height, 0, tipHash)
		if err != nil {
			t.Fatalf("write entity views oracle: %v", err)
		}

		cfg := fixtureConfig(t)
		cfg.Store.Dir = store
		r := New(cfg, zap.NewNop(), nil)
		r.initViewState()
		ct, err := trie.Open(t.TempDir()) // empty claim trie: binds trie height 0
		if err != nil {
			t.Fatalf("open claim trie: %v", err)
		}
		defer ct.Close()
		r.ct = ct

		em, sm, err := r.rewriteEntityViews(height, tipHash)
		if err != nil {
			t.Fatalf("rewrite entity views: %v", err)
		}
		if *em != *om {
			t.Fatalf("entities manifest streamed %+v, oracle %+v", *em, *om)
		}
		if *sm != *osm {
			t.Fatalf("shard manifest streamed %+v, oracle %+v", *sm, *osm)
		}
		// The whole tree must match: entities file and manifest, shard slots, the
		// writer state behind them, and no staging residue left behind.
		compareTrees(t, trie.Dir(store), oracle, "streamed entity views vs whole-coverage write")
		if !trie.EntityShardsBound(trie.Dir(store), height, 0, tipHash) {
			t.Fatal("entity shards unbound after rewrite")
		}
	})
}

// writeFixtureRanges scans each window of a bundled fixture into store through
// the scanner and scan.Write, returning the ranges built from the returned
// manifests. The directories carry real fixture headers with matching
// ValueSHA256 records, so they verify and FillEventValues succeeds on re-read.
func writeFixtureRanges(t *testing.T, store, srcDir string, windows [][2]int64) []scan.Range {
	t.Helper()
	src, err := source.NewFixture(srcDir)
	if err != nil {
		t.Fatalf("open fixture %s: %v", srcDir, err)
	}
	sc := scan.New(src)
	var out []scan.Range
	for _, w := range windows {
		res, err := sc.Scan(context.Background(), w[0], w[1])
		if err != nil {
			t.Fatalf("scan %d..%d: %v", w[0], w[1], err)
		}
		dir := scan.RangeDir(store, w[0], w[1])
		mf, err := scan.Write(dir, res)
		if err != nil {
			t.Fatalf("write range %s: %v", dir, err)
		}
		out = append(out, scan.Range{From: mf.From, To: mf.To, Dir: dir, Manifest: mf})
	}
	return out
}

// coverageOf reads every range's events back in order: the log the whole-
// coverage rewrites consumed. It feeds the oracle only; the paths under test
// never build it, which is what makes the comparison a bound on retention as
// well as a pin on output.
func coverageOf(t *testing.T, ranges []scan.Range) []chain.Event {
	t.Helper()
	var all []chain.Event
	for _, rg := range ranges {
		ev, err := scan.ReadEvents(rg.Dir)
		if err != nil {
			t.Fatalf("read events %s: %v", rg.Dir, err)
		}
		all = append(all, ev...)
	}
	return all
}

func compareFile(t *testing.T, got, want, what string) {
	t.Helper()
	gb, err := os.ReadFile(got)
	if err != nil {
		t.Fatalf("read %s: %v", got, err)
	}
	wb, err := os.ReadFile(want)
	if err != nil {
		t.Fatalf("read oracle %s: %v", want, err)
	}
	if !bytes.Equal(gb, wb) {
		t.Fatalf("%s differs from the coverage-derived expectation\nstreamed: %.200s\noracle:   %.200s", what, gb, wb)
	}
}

func compareTrees(t *testing.T, gotRoot, wantRoot, what string) {
	t.Helper()
	got := readTree(t, gotRoot)
	want := readTree(t, wantRoot)
	for name, wb := range want {
		gb, ok := got[name]
		if !ok {
			t.Fatalf("%s: %s missing from the streamed output (oracle has %d files)", what, name, len(want))
		}
		if !bytes.Equal(gb, wb) {
			t.Fatalf("%s: %s differs\nstreamed: %.200s\noracle:   %.200s", what, name, gb, wb)
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Fatalf("%s: %s present in the streamed output only (staging residue or extra artifact)", what, name)
		}
	}
}

func readTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rel, aerr := filepath.Rel(root, path)
		if aerr != nil {
			return aerr
		}
		out[rel] = data
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}
