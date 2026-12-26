package index

import (
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

// TestUpdateSpanFromEmptyManifest pins the span a fold onto a manifest with no
// events records: the first event seeds it and the loop only widens it, so the
// span matches a cold build over the same events instead of ending at whatever
// height came last.
func TestUpdateSpanFromEmptyManifest(t *testing.T) {
	events := []chain.Event{
		{Height: 3, Name: "alpha", ClaimID: "c1"},
		{Height: 5, Name: "beta", ClaimID: "c2"},
	}

	dir := t.TempDir()
	if _, err := Build(dir, nil); err != nil {
		t.Fatalf("build empty: %v", err)
	}
	got, err := Update(dir, events)
	if err != nil {
		t.Fatalf("update onto empty manifest: %v", err)
	}

	cold, err := Build(t.TempDir(), events)
	if err != nil {
		t.Fatalf("cold build: %v", err)
	}
	if got.From != cold.From || got.To != cold.To {
		t.Errorf("span = %d..%d, want the cold build's %d..%d", got.From, got.To, cold.From, cold.To)
	}
	if got.EventCount != len(events) {
		t.Errorf("event count = %d, want %d", got.EventCount, len(events))
	}
}
