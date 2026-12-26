package index

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/source"
)

// TestIncrementalViewsMatchColdBuild folds the bundled fixtures into the index
// range by range through Update and builds it cold from their union. The three
// view files and the manifest must be byte-identical, including the recorded
// coverage span: Update extends From/To across folds instead of replacing them,
// which is what lets a daemon restart resume a span that grew over many runs.
func TestIncrementalViewsMatchColdBuild(t *testing.T) {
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

	var all []chain.Event
	for _, b := range batches {
		all = append(all, b...)
	}

	dirA := t.TempDir()
	for i, b := range batches {
		if _, err := Update(dirA, b); err != nil {
			t.Fatalf("update batch %d: %v", i, err)
		}
	}
	dirB := t.TempDir()
	cold, err := Build(dirB, all)
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	for _, name := range []string{nameFile, claimIDFile, txFile, "manifest.json"} {
		a, rerr := os.ReadFile(filepath.Join(dirA, name))
		if rerr != nil {
			t.Fatalf("read incremental %s: %v", name, rerr)
		}
		b, rerr := os.ReadFile(filepath.Join(dirB, name))
		if rerr != nil {
			t.Fatalf("read cold %s: %v", name, rerr)
		}
		if !bytes.Equal(a, b) {
			t.Fatalf("%s differs\nincremental: %s\ncold:       %s", name, preview(a), preview(b))
		}
	}

	var incremental Manifest
	raw, err := os.ReadFile(filepath.Join(dirA, manifestName))
	if err != nil {
		t.Fatalf("read incremental manifest: %v", err)
	}
	if err := json.Unmarshal(raw, &incremental); err != nil {
		t.Fatalf("decode incremental manifest: %v", err)
	}
	if incremental.From != cold.From || incremental.To != cold.To || incremental.EventCount != cold.EventCount {
		t.Fatalf("coverage span: incremental [%d,%d] count %d, cold [%d,%d] count %d",
			incremental.From, incremental.To, incremental.EventCount, cold.From, cold.To, cold.EventCount)
	}
	minH, maxH := batchesHeights(batches)
	if incremental.From != minH || incremental.To != maxH {
		t.Fatalf("span should cover the lowest and highest event heights [%d,%d], got [%d,%d]",
			minH, maxH, incremental.From, incremental.To)
	}
}

// batchesHeights returns the lowest and highest event height across all batches.
func batchesHeights(batches [][]chain.Event) (int64, int64) {
	var minH, maxH int64
	first := true
	for _, b := range batches {
		for _, ev := range b {
			if first || ev.Height < minH {
				minH = ev.Height
			}
			if first || ev.Height > maxH {
				maxH = ev.Height
			}
			first = false
		}
	}
	return minH, maxH
}

func preview(b []byte) string {
	s := string(b)
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}
