package trie

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

// TestNameRowsFromFoldsAndOrders pins the row derivation: only naming events carry a
// name, updates collapse to their newest height, case variants stay distinct rows, and
// the output order is lowercased name first so browsing is contiguous.
func TestNameRowsFromFoldsAndOrders(t *testing.T) {
	events := []chain.Event{
		{Height: 5, Op: opClaimName, Name: "Zebra", ClaimID: "c1"},
		{Height: 9, Op: opUpdateClaim, Name: "Zebra", ClaimID: "c1"},
		{Height: 3, Op: opClaimName, Name: "zebra", ClaimID: "c2"},
		{Height: 7, Op: "claim_spend", Name: "Zebra", ClaimID: "c1"},
		{Height: 8, Op: "support_claim", Name: "Zebra", ClaimID: "c9"},
		{Height: 10, Op: opClaimName, Name: "", ClaimID: "c3"},
	}
	rows := NameRowsFrom(events)
	want := []NamePointer{
		{Name: "Zebra", ClaimID: "c1", Height: 9},
		{Name: "zebra", ClaimID: "c2", Height: 3},
	}
	if len(rows) != len(want) {
		t.Fatalf("NameRowsFrom returned %d rows, want %d: %+v", len(rows), len(want), rows)
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, rows[i], want[i])
		}
	}
}

// TestWriteNamesRoundTrip pins the write-and-read contract: the manifest carries the
// identity and checkpoint binding, lookups resolve prefixes under any casing, exact
// casing survives in the rows, and an empty prefix returns the whole directory.
func TestWriteNamesRoundTrip(t *testing.T) {
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1"},
		{Height: 2, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1"},
		{Height: 3, Op: opClaimName, Name: "Beta", ClaimID: "c2"},
		{Height: 4, Op: opClaimName, Name: "beta", ClaimID: "c3"},
		{Height: 5, Op: opClaimName, Name: "gamma", ClaimID: "c4"},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	m, err := WriteNameShards(dir, events, 10, 2, "tip-a")
	if err != nil {
		t.Fatal(err)
	}
	if m.Format != NameShardsFormat || m.Height != 10 || m.TrieHeight != 2 || m.TipHash != "tip-a" {
		t.Errorf("manifest identity = %+v, want format %q bound to height 10 trie 2 tip tip-a", m, NameShardsFormat)
	}
	if m.Count != 4 || m.Chunks != 1 || m.ChunkSize != nameChunkSize {
		t.Errorf("manifest counts = rows %d chunks %d size %d, want 4 rows 1 chunk size %d", m.Count, m.Chunks, m.ChunkSize, nameChunkSize)
	}
	if len(m.Boundaries) != 1 || m.Boundaries[0] != "alpha" {
		t.Errorf("boundaries = %v, want [alpha]", m.Boundaries)
	}

	got, err := LookupNames(dir, "alp")
	if err != nil || len(got) != 1 || got[0].Name != "alpha" || got[0].Height != 2 {
		t.Errorf("LookupNames(alp) = (%+v, %v), want the folded alpha row at height 2", got, err)
	}

	// A query in any casing finds every casing of a name; rows keep exact casing.
	got, err = LookupNames(dir, "BETA")
	if err != nil || len(got) != 2 {
		t.Fatalf("LookupNames(BETA) = (%+v, %v), want two rows", got, err)
	}
	if got[0].Name != "Beta" || got[1].Name != "beta" {
		t.Errorf("case-variant order = %q then %q, want Beta then beta by exact-name tiebreak", got[0].Name, got[1].Name)
	}

	got, err = LookupNames(dir, "")
	if err != nil || len(got) != 4 {
		t.Errorf("LookupNames(empty) = (%+v, %v), want all four rows", got, err)
	}

	got, err = LookupNames(dir, "no-such")
	if err != nil || len(got) != 0 {
		t.Errorf("LookupNames(no-such) = (%+v, %v), want no rows and no error", got, err)
	}
}

// TestNameShardSetSplitMatchesOneShot pins determinism across build paths: rows added
// batch by batch commit byte-identical chunks and a byte-identical manifest to one
// derivation over their union.
func TestNameShardSetSplitMatchesOneShot(t *testing.T) {
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1"},
		{Height: 2, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1"},
		{Height: 3, Op: opClaimName, Name: "Beta", ClaimID: "c2"},
		{Height: 4, Op: opClaimName, Name: "beta", ClaimID: "c3"},
		// An update to an earlier name lands in the second batch and must collapse
		// with its original row in the sorted set.
		{Height: 9, Op: opUpdateClaim, Name: "Beta", ClaimID: "c2"},
	}
	splitDir := filepath.Join(t.TempDir(), "trie-split")
	s := NewNameShardSet()
	s.Add(NameRowsFrom(events[:2]))
	s.Add(NameRowsFrom(events[2:]))
	mSplit, err := s.Write(splitDir, 10, 2, "tip-a")
	if err != nil {
		t.Fatal(err)
	}

	oneDir := filepath.Join(t.TempDir(), "trie-one")
	mOne, err := WriteNameShards(oneDir, events, 10, 2, "tip-a")
	if err != nil {
		t.Fatal(err)
	}

	a, err := json.Marshal(mSplit)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(mOne)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Errorf("split manifest = %s, one-shot manifest = %s, want identical", a, b)
	}
	splitFiles := chunkFiles(t, NameShardsDir(splitDir))
	oneFiles := chunkFiles(t, NameShardsDir(oneDir))
	if len(splitFiles) != len(oneFiles) || len(splitFiles) == 0 {
		t.Fatalf("chunk file counts = %d vs %d, want equal and non-zero", len(splitFiles), len(oneFiles))
	}
	for name, data := range splitFiles {
		other, ok := oneFiles[name]
		if !ok || !bytes.Equal(data, other) {
			t.Errorf("chunk %s differs between build paths", name)
		}
	}
}

// TestLookupNamesSpansChunks pins the reader's chunk walk: a prefix run that crosses a
// chunk boundary fetches every chunk it spans, every chunk body stays within the size
// knob, and results match filtering the directory under the same normalization.
func TestLookupNamesSpansChunks(t *testing.T) {
	const total = 6000
	var events []chain.Event
	for i := 0; i < total; i++ {
		events = append(events, chain.Event{
			Height:  int64(i),
			Op:      opClaimName,
			Name:    fmt.Sprintf("name-%05d", i),
			ClaimID: fmt.Sprintf("c%05d", i),
		})
	}
	dir := filepath.Join(t.TempDir(), "trie")
	m, err := WriteNameShards(dir, events, 10, 2, "tip-a")
	if err != nil {
		t.Fatal(err)
	}
	if m.Chunks < 2 || m.Count != total {
		t.Fatalf("manifest = rows %d chunks %d, want %d rows in at least 2 chunks", m.Count, m.Chunks, total)
	}

	for _, file := range chunkFiles(t, NameShardsDir(dir)) {
		nl := bytes.IndexByte(file, '\n')
		if nl < 0 {
			t.Fatalf("chunk has no self-descriptor line")
		}
		if body := len(file) - nl - 1; body > nameChunkSize {
			t.Errorf("chunk body is %d bytes, limit is %d", body, nameChunkSize)
		}
	}

	// "name-05" matches the last thousand names; at this density the run crosses a
	// chunk boundary, so the walk must continue past the first chunk.
	got, err := LookupNames(dir, "name-05")
	if err != nil {
		t.Fatal(err)
	}
	var want int
	for i := 0; i < total; i++ {
		if strings.HasPrefix(strings.ToLower(fmt.Sprintf("name-%05d", i)), "name-05") {
			want++
		}
	}
	if len(got) != want || want == 0 {
		t.Errorf("LookupNames(name-05) returned %d rows, want %d", len(got), want)
	}
	if len(got) > 0 && (got[0].Name != "name-05000" || got[len(got)-1].Name != fmt.Sprintf("name-%05d", total-1)) {
		t.Errorf("run ends = %q..%q, want name-05000..last", got[0].Name, got[len(got)-1].Name)
	}
}

// TestLookupNamesTamperedAndMissingChunks pins the loud-failure contract: a tampered
// chunk is never trusted, and a chunk missing under a declared directory fails instead
// of silently truncating the listing.
func TestLookupNamesTamperedAndMissingChunks(t *testing.T) {
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1"},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2"},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteNameShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(NameShardsDir(dir), nameChunkFileName(0))

	tamperBody(t, path)
	if _, err := LookupNames(dir, "al"); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("LookupNames after tamper: err = %v, want hash mismatch", err)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupNames(dir, "al"); err == nil || !strings.Contains(err.Error(), "name chunk") {
		t.Errorf("LookupNames after removing chunk: err = %v, want a read failure", err)
	}
}

// TestWriteNamesPrunesVacatedChunks pins that shrinking coverage removes the chunks past
// the new count and leaves nothing behind for readers to trip over.
func TestWriteNamesPrunesVacatedChunks(t *testing.T) {
	var events []chain.Event
	for i := 0; i < 6000; i++ {
		events = append(events, chain.Event{
			Height:  int64(i),
			Op:      opClaimName,
			Name:    fmt.Sprintf("name-%05d", i),
			ClaimID: fmt.Sprintf("c%05d", i),
		})
	}
	dir := filepath.Join(t.TempDir(), "trie")
	before, err := WriteNameShards(dir, events, 10, 2, "tip-a")
	if err != nil {
		t.Fatal(err)
	}
	if before.Chunks < 2 {
		t.Fatalf("first write produced %d chunks, want at least 2 so pruning is observable", before.Chunks)
	}

	shrunk := events[:100]
	after, err := WriteNameShards(dir, shrunk, 11, 2, "tip-b")
	if err != nil {
		t.Fatal(err)
	}
	for name := range chunkFiles(t, NameShardsDir(dir)) {
		idx, ok := parseNameChunkFileName(name)
		if !ok || idx >= after.Chunks {
			t.Errorf("stale chunk %s survives a shrink to %d chunks", name, after.Chunks)
		}
	}
	got, err := LookupNames(dir, "name-05")
	if err != nil || len(got) != 0 {
		t.Errorf("LookupNames(name-05) after shrink = (%+v, %v), want no rows", got, err)
	}
}

// TestWriteNamesSkipUnchanged pins the skip discipline on a position-global layout: an
// unchanged rewrite trusts the recorded sha256, so a tampered chunk survives and lookup
// fails loudly; a deleted chunk is rewritten even when its sha256 still matches; and a
// changed row re-renders its chunk and repairs it.
func TestWriteNamesSkipUnchanged(t *testing.T) {
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1"},
		{Height: 2, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1"},
		{Height: 3, Op: opClaimName, Name: "beta", ClaimID: "c2"},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteNameShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(NameShardsDir(dir), nameChunkFileName(0))

	tamperBody(t, path)
	if _, err := WriteNameShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupNames(dir, "al"); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("tampered chunk after unchanged rewrite: err = %v, want hash mismatch", err)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteNameShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	got, err := LookupNames(dir, "al")
	if err != nil || len(got) != 1 || got[0].Height != 2 {
		t.Errorf("LookupNames after restoring missing chunk = (%+v, %v), want the alpha row", got, err)
	}

	changed := append(append([]chain.Event{}, events...), chain.Event{
		Height:  9,
		Op:      opUpdateClaim,
		Name:    "alpha",
		ClaimID: "c1",
	})
	if _, err := WriteNameShards(dir, changed, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	got, err = LookupNames(dir, "al")
	if err != nil || len(got) != 1 || got[0].Height != 9 {
		t.Errorf("LookupNames(changed row) = (%+v, %v), want height 9", got, err)
	}
}

// TestNameShardsBound pins the bound check: only an exact checkpoint triple binds, and
// a missing manifest is not bound.
func TestNameShardsBound(t *testing.T) {
	events := []chain.Event{{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1"}}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteNameShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if !NameShardsBound(dir, 10, 2, "tip-a") {
		t.Error("NameShardsBound(10, 2, tip-a) = false, want true")
	}
	for _, tc := range []struct {
		h, th int64
		tip   string
	}{
		{11, 2, "tip-a"},
		{10, 3, "tip-a"},
		{10, 2, "tip-b"},
	} {
		if NameShardsBound(dir, tc.h, tc.th, tc.tip) {
			t.Errorf("NameShardsBound(%d, %d, %s) = true, want false", tc.h, tc.th, tc.tip)
		}
	}
	if NameShardsBound(filepath.Join(t.TempDir(), "missing"), 10, 2, "tip-a") {
		t.Error("NameShardsBound on a missing manifest = true, want false")
	}
}

// chunkFiles reads every file in a shard directory into memory keyed by file name.
func chunkFiles(t *testing.T, shardDir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(shardDir)
	if err != nil {
		t.Fatalf("read %s: %v", shardDir, err)
	}
	out := make(map[string][]byte, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(shardDir, e.Name()))
		if err != nil {
			t.Fatalf("read %s/%s: %v", shardDir, e.Name(), err)
		}
		out[e.Name()] = data
	}
	return out
}
