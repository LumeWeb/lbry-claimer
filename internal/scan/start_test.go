package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/source"
)

func TestRequireStart(t *testing.T) {
	cases := []struct {
		name    string
		from    int64
		prevTo  int64
		fixture bool
		wantErr bool
	}{
		{"genesis start", 0, -1, false, false},
		{"height one start", 1, -1, false, false},
		{"mid-history with no state", 145000, -1, false, true},
		{"mid-history with a gap", 145004, 145001, false, true},
		{"mid-history contiguous", 145004, 145003, false, false},
		{"fixture may start anywhere", 145000, -1, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := RequireStart(tc.from, tc.prevTo, tc.fixture)
			if tc.wantErr && err == nil {
				t.Fatalf("RequireStart(%d, %d, fixture=%t) accepted", tc.from, tc.prevTo, tc.fixture)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("RequireStart(%d, %d, fixture=%t) refused: %v", tc.from, tc.prevTo, tc.fixture, err)
			}
		})
	}
}

// TestVerifiedRangesAndReadEvents checks that the daemon can find what is
// already on disk and replay it, which is what makes a contiguous restart
// resolve spends of claims created in an earlier range.
func TestVerifiedRangesAndReadEvents(t *testing.T) {
	src, err := source.NewFixture("../source/testdata/blocks")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	first, err := New(src).Scan(context.Background(), 145000, 145003)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Write(filepath.Join(dir, "00145000-00145003"), first); err != nil {
		t.Fatal(err)
	}

	ranges, err := VerifiedRanges(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ranges) != 1 || ranges[0].From != 145000 || ranges[0].To != 145003 {
		t.Fatalf("ranges = %+v", ranges)
	}

	events, err := ReadEvents(ranges[0].Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != len(first.Events) {
		t.Fatalf("read %d events, wrote %d", len(events), len(first.Events))
	}
}

func TestVerifiedRangesSkipsUnverified(t *testing.T) {
	src, err := source.NewFixture("../source/testdata/blocks")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	res, err := New(src).Scan(context.Background(), 145000, 145003)
	if err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "00145000-00145003")
	if _, err := Write(good, res); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "00145004-00145007")
	if _, err := Write(bad, res); err != nil {
		t.Fatal(err)
	}
	// Corrupt the second range so it no longer verifies.
	if err := os.WriteFile(filepath.Join(bad, "events.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ranges, err := VerifiedRanges(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ranges) != 1 || ranges[0].To != 145003 {
		t.Fatalf("expected only the verified range, got %+v", ranges)
	}
}
