package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/source"
)

// writeFixtureRanges lays down three contiguous verified ranges over the
// fixture, which covers heights 145000..145010.
func writeFixtureRanges(t *testing.T) string {
	t.Helper()
	src, err := source.NewFixture("../source/testdata/blocks")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, r := range [][2]int64{{145000, 145003}, {145004, 145007}, {145008, 145010}} {
		res, err := New(src).Scan(context.Background(), r[0], r[1])
		if err != nil {
			t.Fatal(err)
		}
		name := RangeDirName(r[0], r[1])
		if _, err := Write(filepath.Join(dir, name), res); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestVerifyChainContiguous(t *testing.T) {
	dir := writeFixtureRanges(t)
	rep, err := VerifyChain(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.From != 145000 || rep.To != 145010 || rep.Ranges != 3 {
		t.Fatalf("report = %+v", rep)
	}
	if rep.Headers != 11 {
		t.Fatalf("headers = %d, want 11", rep.Headers)
	}

	// The link between ranges must be the real header hash, not just a manifest
	// field that happens to match.
	ranges, err := VerifiedRanges(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(ranges); i++ {
		if ranges[i].Manifest.PrevHash != ranges[i-1].Manifest.TipHash {
			t.Fatalf("range %d prev hash %s, previous tip %s",
				ranges[i].From, ranges[i].Manifest.PrevHash, ranges[i-1].Manifest.TipHash)
		}
	}
}

// TestVerifyChainRejectsGap is the point of the chain walk: a deleted range
// directory leaves every surviving range individually valid, so only the walk
// notices that the chain is broken.
func TestVerifyChainRejectsGap(t *testing.T) {
	dir := writeFixtureRanges(t)
	if err := os.RemoveAll(filepath.Join(dir, "00145004-00145007")); err != nil {
		t.Fatal(err)
	}
	_, err := VerifyChain(dir)
	if err == nil {
		t.Fatal("chain walk accepted a deleted middle range")
	}
	if !strings.Contains(err.Error(), "does not follow") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyChainRejectsEmptyDir(t *testing.T) {
	dir := t.TempDir()
	if _, err := VerifyChain(dir); err == nil {
		t.Fatal("chain walk accepted a directory with no ranges")
	}
}

func TestVerifyChainRejectsOverlap(t *testing.T) {
	dir := writeFixtureRanges(t)
	// Rewrite the last range so it starts before the previous one ends.
	src, err := source.NewFixture("../source/testdata/blocks")
	if err != nil {
		t.Fatal(err)
	}
	res, err := New(src).Scan(context.Background(), 145007, 145010)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Write(filepath.Join(dir, "00145007-00145010"), res); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "00145008-00145010")); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyChain(dir); err == nil {
		t.Fatal("chain walk accepted overlapping ranges")
	}
}

func TestVerifyRejectsManifestPrevHash(t *testing.T) {
	dir := writeFixtureRanges(t)
	path := filepath.Join(dir, "00145004-00145007", "manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"prev_hash": "`, `"prev_hash": "deadbeef`, 1)
	if tampered == string(raw) {
		t.Fatal("manifest has no prev_hash field to tamper")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(filepath.Join(dir, "00145004-00145007")); err == nil {
		t.Fatal("verify accepted a manifest prev_hash the headers do not have")
	}
}

// TestVerifyChainRejectsMisnamedRange checks that a directory whose name does
// not match the manifest it contains is left out. The chain walk takes heights
// from the name, so a directory lying about its own range would otherwise be
// misplaced in the chain.
func TestVerifyChainRejectsMisnamedRange(t *testing.T) {
	dir := writeFixtureRanges(t)
	src, err := source.NewFixture("../source/testdata/blocks")
	if err != nil {
		t.Fatal(err)
	}
	res, err := New(src).Scan(context.Background(), 145004, 145007)
	if err != nil {
		t.Fatal(err)
	}
	// Same contents, wrong name, in place of the correctly named directory.
	if _, err := Write(filepath.Join(dir, "00000000-00000003"), res); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "00145004-00145007")); err != nil {
		t.Fatal(err)
	}
	ranges, err := VerifiedRanges(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, rg := range ranges {
		if rg.From == 0 {
			t.Fatal("a directory named 00000000-00000003 was accepted with a 145004 manifest")
		}
	}
	if _, err := VerifyChain(dir); err == nil {
		t.Fatal("chain walk accepted a misnamed range directory")
	}
}

// TestVerifyChainFloorAcceptsRecordedStart checks the happy path: a chain that
// begins at the recorded floor.
func TestVerifyChainFloorAcceptsRecordedStart(t *testing.T) {
	dir := writeFixtureRanges(t)
	rep, err := VerifyChainFloor(dir, 145000)
	if err != nil {
		t.Fatal(err)
	}
	if rep.From != 145000 || rep.Ranges != 3 {
		t.Fatalf("report = %+v", rep)
	}
}

// TestVerifyChainFloorRejectsLostFirstRange is the case the floor exists for.
// Contiguity alone passes: the two surviving ranges still follow one another,
// so VerifyChain reports the chain as fine starting at 145004. Deleting the
// first range directory dropped 145000..145003 and nothing else noticed.
func TestVerifyChainFloorRejectsLostFirstRange(t *testing.T) {
	dir := writeFixtureRanges(t)
	if err := os.RemoveAll(filepath.Join(dir, "00145000-00145003")); err != nil {
		t.Fatal(err)
	}

	rep, err := VerifyChain(dir)
	if err != nil {
		t.Fatalf("VerifyChain should still pass on a contiguous remainder: %v", err)
	}
	if rep.From != 145004 {
		t.Fatalf("VerifyChain reported start %d, want 145004", rep.From)
	}

	if _, err := VerifyChainFloor(dir, 145000); err == nil {
		t.Fatal("floor check accepted a chain that starts above the recorded floor")
	}
}

func TestVerifyChainFloorRejectsNegativeFloor(t *testing.T) {
	dir := writeFixtureRanges(t)
	if _, err := VerifyChainFloor(dir, -1); err == nil {
		t.Fatal("floor check accepted a negative floor")
	}
}

// TestRangeDirIsChainVerifiable pins that the directory a range is written to
// is the directory VerifyChain reads. The daemon and the one-off scan both use
// RangeDir; before they shared it, the one-off scan wrote a flat directory that
// verified on its own but was invisible to VerifyChain, which derives the
// heights from the name.
func TestRangeDirIsChainVerifiable(t *testing.T) {
	src, err := source.NewFixture("../source/testdata/blocks")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, r := range [][2]int64{{145000, 145003}, {145004, 145010}} {
		res, err := New(src).Scan(context.Background(), r[0], r[1])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Write(RangeDir(dir, r[0], r[1]), res); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := VerifyChain(dir)
	if err != nil {
		t.Fatalf("VerifyChain over RangeDir output: %v", err)
	}
	if rep.From != 145000 || rep.To != 145010 || rep.Ranges != 2 {
		t.Fatalf("report = %+v, want 145000..145010 over 2 ranges", rep)
	}

	// The heights VerifyChain derives must match what was written.
	ranges, err := VerifiedRanges(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ranges) != 2 {
		t.Fatalf("found %d ranges, want 2", len(ranges))
	}
	for i, rg := range ranges {
		if rg.From != ranges[i].Manifest.From || rg.To != ranges[i].Manifest.To {
			t.Errorf("range %d name disagrees with manifest: %d..%d vs %d..%d",
				i, rg.From, rg.To, rg.Manifest.From, rg.Manifest.To)
		}
	}
}
