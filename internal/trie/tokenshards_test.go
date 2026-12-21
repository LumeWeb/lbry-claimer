package trie

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
)

// v2Value builds a bare v2 claim value on the wire -- an unsigned envelope
// (0x00 marker) wrapping the fields this decoder reads: field 1 as an empty
// stream so the claim carries a type, field 8 as the title, and field 11
// repeated for each tag. The field numbers are the ones the real chain value at
// height 2249024 uses (title "CH 111 to 120 Twinkle story", tags story and
// film & animation), so a drift fails TestV2ValueCarriesTitleAndTags first.
// Strings stay under 128 bytes so single-byte lengths hold.
func v2Value(title string, tags ...string) []byte {
	var body []byte
	body = append(body, 0x0a, 0x00) // field 1: empty stream message, so GetType is non-nil
	if title != "" {
		body = append(body, 0x42, byte(len(title)))
		body = append(body, title...)
	}
	for _, tag := range tags {
		body = append(body, 0x5a, byte(len(tag)))
		body = append(body, tag...)
	}
	return append([]byte{0x00}, body...) // unsigned envelope marker
}

// TestV2ValueCarriesTitleAndTags pins the helper's wire knowledge before any
// view test leans on it: the hand-built unsigned envelope decodes to the title
// and tags given. If a field number drifts, this fails first and points here.
func TestV2ValueCarriesTitleAndTags(t *testing.T) {
	m, status := claim.Decode(v2Value("Hello World", "golang"))
	if status != claim.MetaOK || m == nil {
		t.Fatalf("Decode(v2Value) = (%+v, %v), want MetaOK", m, status)
	}
	if m.Title != "Hello World" {
		t.Errorf("Title = %q, want Hello World", m.Title)
	}
	if len(m.Tags) != 1 || m.Tags[0] != "golang" {
		t.Errorf("Tags = %v, want [golang]", m.Tags)
	}
}

func TestTokenSlotDeterministic(t *testing.T) {
	first := tokenSlot("hello world", tokenShardBits)
	second := tokenSlot("hello world", tokenShardBits)
	if first != second {
		t.Errorf("tokenSlot unstable: %d then %d", first, second)
	}
	if first < 0 || first >= 1<<tokenShardBits {
		t.Errorf("tokenSlot %d outside [0, %d)", first, 1<<tokenShardBits)
	}
}

func TestWriteTokenShardsRoundTrip(t *testing.T) {
	events := []chain.Event{
		// alpha declares "Hello World" tagged golang, then updates with the same
		// wording: the duplicate rows fold to the newest height.
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: v2Value("Hello World", "golang")},
		{Height: 2, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1", Value: v2Value("Hello World", "golang")},
		// beta carries the tag " story " and a title whose words include story:
		// trimming and the collision index it once.
		{Height: 3, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: v2Value("Tag Story", " story ")},
		// A support carries no indexed words: skipped.
		{Height: 4, Op: "support_claim", Name: "beta", ClaimID: "c2", Value: v2Value("Support Text")},
		// gamma predates the envelope era but still carries a title: the JSON
		// form feeds the view too.
		{Height: 5, Op: opClaimName, Name: "gamma", ClaimID: "c3", Value: []byte(`{"ver": "0.0.3", "title": "Legacy Era"}`)},
		// delta decodes but carries nothing readable: no keys, no rows.
		{Height: 6, Op: opClaimName, Name: "delta", ClaimID: "c4", Value: v2Value("")},
		// epsilon's value is bytes no decoder accepts: skipped, not fatal.
		{Height: 7, Op: opClaimName, Name: "epsilon", ClaimID: "c5", Value: []byte{0xFF, 0xFF, 0xFF}},
	}

	dir := filepath.Join(t.TempDir(), "trie")
	m, err := WriteTokenShards(dir, events, 7, 7, fakeHash("ee"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Format != TokenShardsFormat {
		t.Errorf("manifest format = %q, want %q", m.Format, TokenShardsFormat)
	}
	if m.Height != 7 || m.TrieHeight != 7 || m.TipHash != fakeHash("ee") {
		t.Errorf("manifest bound = (%d, %d, %s), want (7, 7, %s)", m.Height, m.TrieHeight, m.TipHash, fakeHash("ee"))
	}
	if m.Bits != tokenShardBits {
		t.Errorf("manifest bits = %d, want %d", m.Bits, tokenShardBits)
	}
	// alpha folds to three rows at height 2, beta two, gamma two: seven total.
	// Supports, the empty value, and the malformed bytes add nothing.
	if m.Count != 7 {
		t.Errorf("manifest count = %d, want 7", m.Count)
	}

	want := []TokenPointer{
		{Token: "golang", Name: "alpha", ClaimID: "c1", Height: 2},
		{Token: "hello", Name: "alpha", ClaimID: "c1", Height: 2},
		{Token: "world", Name: "alpha", ClaimID: "c1", Height: 2},
		{Token: "story", Name: "beta", ClaimID: "c2", Height: 3},
		{Token: "tag", Name: "beta", ClaimID: "c2", Height: 3},
		{Token: "legacy", Name: "gamma", ClaimID: "c3", Height: 5},
		{Token: "era", Name: "gamma", ClaimID: "c3", Height: 5},
	}
	for _, w := range want {
		got, err := LookupToken(dir, w.Token)
		if err != nil || len(got) != 1 {
			t.Fatalf("LookupToken(%q) = (%+v, %v), want one pointer", w.Token, got, err)
		}
		if got[0] != w {
			t.Errorf("LookupToken(%q)[0] = %+v, want %+v (fold keeps the newest height)", w.Token, got[0], w)
		}
		file := tokenShardFileName(tokenSlot(w.Token, tokenShardBits))
		data, err := os.ReadFile(filepath.Join(TokenShardsDir(dir), file))
		if err != nil {
			t.Fatalf("slot file %s missing: %v", file, err)
		}
		if !strings.Contains(string(data), w.Name) || !strings.Contains(string(data), w.ClaimID) {
			t.Errorf("slot file %s does not contain the %q row for %s/%s", file, w.Token, w.Name, w.ClaimID)
		}
	}

	// The manifest records the occupied slot count and carries no per-slot index;
	// every expected token resolves through the production slot function to a
	// file whose header describes exactly the body that follows it, rows in
	// canonical order.
	slotSet := map[int]bool{}
	for _, w := range want {
		slotSet[tokenSlot(w.Token, tokenShardBits)] = true
	}
	if m.Slots != len(slotSet) {
		t.Errorf("manifest slots = %d, want %d", m.Slots, len(slotSet))
	}
	occupied := make([]int, 0, len(slotSet))
	for slot := range slotSet {
		occupied = append(occupied, slot)
	}
	sort.Ints(occupied)
	for _, slot := range occupied {
		file := tokenShardFileName(slot)
		data, err := os.ReadFile(filepath.Join(TokenShardsDir(dir), file))
		if err != nil {
			t.Fatal(err)
		}
		split := bytes.IndexByte(data, '\n')
		if split < 0 {
			t.Fatalf("slot file %s has no header line", file)
		}
		var header tokenShardHeader
		if err := json.Unmarshal(data[:split], &header); err != nil {
			t.Fatalf("slot %s header decode: %v", file, err)
		}
		var rows []TokenPointer
		dec := json.NewDecoder(bytes.NewReader(data[split+1:]))
		for dec.More() {
			var p TokenPointer
			if err := dec.Decode(&p); err != nil {
				t.Fatalf("slot %s row decode: %v", file, err)
			}
			rows = append(rows, p)
		}
		if len(rows) != header.Count {
			t.Errorf("slot %s holds %d rows, header says %d", file, len(rows), header.Count)
		}
		for i := 1; i < len(rows); i++ {
			if rows[i-1] == rows[i] {
				t.Errorf("slot %s has duplicate rows", file)
			} else if !lessTokenPointer(rows[i-1], rows[i]) {
				t.Errorf("slot %s rows out of order: %+v before %+v", file, rows[i-1], rows[i])
			}
		}
	}

	// A phrase is not indexed: only single words and whole tags are.
	if got, err := LookupToken(dir, "hello world"); err != nil || len(got) != 0 {
		t.Errorf("LookupToken(phrase) = (%+v, %v), want no pointers", got, err)
	}
	// An unknown token returns nothing rather than an error.
	if got, err := LookupToken(dir, "zzz"); err != nil || len(got) != 0 {
		t.Errorf("LookupToken(unknown) = (%+v, %v), want no pointers", got, err)
	}
}

// TestTokenShardSetAddAcrossSplitsMatchesOneShot pins the incremental contract:
// rows added across several Adds commit byte-identical slots to one derivation
// over their union, a duplicate collapsing across the split keeps the newest
// height, and a recommit with no new rows commits identical bytes again.
func TestTokenShardSetAddAcrossSplitsMatchesOneShot(t *testing.T) {
	// alpha's update lands in the later range than its original: the duplicate
	// must collapse across the split exactly as one derivation would.
	first := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: v2Value("One Two", "aa")},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: v2Value("Three")},
	}
	second := []chain.Event{
		{Height: 3, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1", Value: v2Value("One Two", "aa")},
		// A support and a malformed value declare no pointer: both are skipped.
		{Height: 4, Op: "support_claim", Name: "gamma", ClaimID: "c3", Value: v2Value("Support Text")},
		{Height: 5, Op: opClaimName, Name: "delta", ClaimID: "c4", Value: []byte{0xFF, 0xFF, 0xFF}},
	}

	dirSplit := filepath.Join(t.TempDir(), "trie-split")
	split := NewTokenShardSet()
	split.Add(TokenRowsFrom(first))
	split.Add(TokenRowsFrom(second))
	mSplit, err := split.Write(dirSplit, 10, 3, "tip-x")
	if err != nil {
		t.Fatal(err)
	}

	dirWhole := filepath.Join(t.TempDir(), "trie-whole")
	all := append(append([]chain.Event{}, first...), second...)
	mWhole, err := WriteTokenShards(dirWhole, all, 10, 3, "tip-x")
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(*mSplit, *mWhole) {
		t.Errorf("split manifest = %+v, want %+v", *mSplit, *mWhole)
	}
	// alpha contributes aa, one, two at the update's height; beta three: the
	// duplicate folds away.
	if mSplit.Count != 4 {
		t.Errorf("manifest count = %d, want 4: duplicate collapsed, support and malformed skipped", mSplit.Count)
	}

	// Every slot file byte-identical between the two commits.
	splitDir := TokenShardsDir(dirSplit)
	wholeDir := TokenShardsDir(dirWhole)
	entries, err := os.ReadDir(splitDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		a, err := os.ReadFile(filepath.Join(splitDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(wholeDir, e.Name()))
		if err != nil {
			t.Fatalf("whole commit missing %s: %v", e.Name(), err)
		}
		if string(a) != string(b) {
			t.Errorf("slot file %s differs between split and whole commits", e.Name())
		}
	}

	// The folded row carries the update's height, not the original's.
	got, err := LookupToken(dirSplit, "one")
	if err != nil || len(got) != 1 || got[0].Height != 3 {
		t.Errorf("folded row across split = (%+v, %v), want height 3", got, err)
	}

	// Recommitting with no new rows commits identical bytes again.
	mAgain, err := split.Write(dirSplit, 10, 3, "tip-x")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*mAgain, *mSplit) {
		t.Errorf("recommit manifest = %+v, want %+v", *mAgain, *mSplit)
	}
}

// TestTokenShardSetGrownSlotRecommits pins that a slot gaining a row for a
// second claim under the same token is rewritten instead of kept as-is.
func TestTokenShardSetGrownSlotRecommits(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "trie-seq")
	set := NewTokenShardSet()
	set.Add(TokenRowsFrom([]chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: v2Value("Shared")},
	}))
	if _, err := set.Write(dir, 5, 1, "tip-1"); err != nil {
		t.Fatal(err)
	}
	set.Add(TokenRowsFrom([]chain.Event{
		{Height: 6, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: v2Value("Shared")},
	}))
	m, err := set.Write(dir, 6, 2, "tip-2")
	if err != nil {
		t.Fatal(err)
	}
	// One token under two claims: both pointers share one slot.
	if m.Count != 2 {
		t.Errorf("manifest count = %d, want 2 (one token, two claims)", m.Count)
	}
	got, err := LookupToken(dir, "shared")
	if err != nil || len(got) != 2 {
		t.Errorf("LookupToken after grow = (%+v, %v), want two pointers", got, err)
	}
}

func TestWriteTokenShardsPrunesUnoccupied(t *testing.T) {
	// Tokens ride on tags so each occupies exactly one slot; the drop candidate
	// must land in a different slot than the keep token.
	keep := "alpha"
	var drop string
	for _, cand := range []string{"beta", "gamma", "delta", "epsilon", "zeta"} {
		if tokenSlot(cand, tokenShardBits) != tokenSlot(keep, tokenShardBits) {
			drop = cand
			break
		}
	}
	if drop == "" {
		t.Fatal("no candidate token lands in a different slot")
	}

	dir := filepath.Join(t.TempDir(), "trie")
	both := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: v2Value("", keep)},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: v2Value("", drop)},
	}
	if _, err := WriteTokenShards(dir, both, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	dropSlot := tokenSlot(drop, tokenShardBits)
	dropPath := filepath.Join(TokenShardsDir(dir), tokenShardFileName(dropSlot))
	if _, err := os.Stat(dropPath); err != nil {
		t.Fatalf("drop slot file missing before prune: %v", err)
	}

	only := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: v2Value("Alpha Term")},
	}
	if _, err := WriteTokenShards(dir, only, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dropPath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("pruned slot file stat = %v, want not-exist", err)
	}
	if got, err := LookupToken(dir, drop); err != nil || len(got) != 0 {
		t.Errorf("LookupToken(pruned token) = (%+v, %v), want no pointers", got, err)
	}
	if got, err := LookupToken(dir, keep); err != nil || len(got) != 1 {
		t.Errorf("LookupToken(kept token) = (%+v, %v), want one pointer", got, err)
	}
}

// TestWriteTokenShardsSkipUnchanged pins the skip contract: an unchanged slot
// keeps the file on disk, a missing one is rewritten, and a changed row in an
// occupied slot rewrites it -- repairing tampering only when its content
// actually changes, never by an unchanged rewrite.
func TestWriteTokenShardsSkipUnchanged(t *testing.T) {
	termA := "alpha"
	var termB string
	for _, cand := range []string{"beta", "gamma", "delta", "epsilon", "zeta"} {
		if tokenSlot(cand, tokenShardBits) != tokenSlot(termA, tokenShardBits) {
			termB = cand
			break
		}
	}
	if termB == "" {
		t.Fatal("no candidate token lands in a different slot")
	}

	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: v2Value("", termA)},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: v2Value("", termB)},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteTokenShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}

	slotA := tokenSlot(termA, tokenShardBits)
	slotB := tokenSlot(termB, tokenShardBits)
	pathA := filepath.Join(TokenShardsDir(dir), tokenShardFileName(slotA))
	pathB := filepath.Join(TokenShardsDir(dir), tokenShardFileName(slotB))

	// Tamper with slot A, then rewrite identical coverage: the skip path trusts
	// the recorded sha256, not the file's integrity, so the tamper survives and
	// lookup fails loudly.
	raw, err := os.ReadFile(pathA)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-2] ^= 0xFF
	if err := os.WriteFile(pathA, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteTokenShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupToken(dir, termA); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("tampered slot after unchanged rewrite: err = %v, want hash mismatch", err)
	}

	// Delete slot B's file and rewrite identical coverage: the missing file is
	// rewritten even though its recorded sha256 still matches.
	if err := os.Remove(pathB); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteTokenShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if got, err := LookupToken(dir, termB); err != nil || len(got) != 1 {
		t.Errorf("LookupToken after restoring missing slot = (%+v, %v), want one pointer", got, err)
	}

	// Change a row inside the tampered slot -- same token, different claim id --
	// so its sha256 changes: the rewrite replaces the file and repairs it.
	changed := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c9", Value: v2Value("", termA)},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: v2Value("", termB)},
	}
	if _, err := WriteTokenShards(dir, changed, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	got, err := LookupToken(dir, termA)
	if err != nil || len(got) != 1 || got[0].ClaimID != "c9" {
		t.Errorf("LookupToken(changed row) = (%+v, %v), want the c9 pointer", got, err)
	}
}

// TestLookupToken pins the reader contract: a tampered slot file is never
// trusted; a manifest whose layout disagrees with the writer's fails loudly
// rather than resolving keys into a different slot; a missing manifest fails.
func TestLookupToken(t *testing.T) {
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: v2Value("Reader Term")},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteTokenShards(dir, events, 10, 1, "tip-a"); err != nil {
		t.Fatal(err)
	}

	got, err := LookupToken(dir, "reader")
	if err != nil || len(got) != 1 || got[0].Name != "alpha" || got[0].ClaimID != "c1" {
		t.Fatalf("LookupToken(reader) = (%+v, %v), want the alpha pointer", got, err)
	}

	slot := tokenSlot("reader", tokenShardBits)
	path := filepath.Join(TokenShardsDir(dir), tokenShardFileName(slot))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-2] ^= 0xFF
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupToken(dir, "reader"); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("tampered slot: err = %v, want hash mismatch", err)
	}

	// A slot file that is not on disk reads as no pointers rather than an error;
	// the daemon rebuilds an inconsistent view from verified coverage.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got, err := LookupToken(dir, "reader"); err != nil || len(got) != 0 {
		t.Errorf("LookupToken(missing slot file) = (%+v, %v), want no pointers", got, err)
	}

	// A manifest whose layout disagrees with the writer's must fail loudly;
	// trusting its bits would resolve tokens into a different slot and miss
	// silently.
	md, err := os.ReadFile(TokenShardsManifestPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var m TokenShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatal(err)
	}
	m.Bits = tokenShardBits + 1
	tampered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(TokenShardsManifestPath(dir), tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupToken(dir, "reader"); err == nil {
		t.Error("tampered bits: want an error, got a silent miss")
	}

	if err := os.Remove(TokenShardsManifestPath(dir)); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupToken(dir, "reader"); err == nil {
		t.Error("missing manifest: want an error")
	}
}

// TestTokenShardsBound pins the binding check the daemon reconciles against:
// bound only to the exact checkpoint triple, and false for a missing view.
// TestLookupTokenNormalizesQuery pins that a query is normalized the way
// tokenKeys stores keys -- lowercased and trimmed -- so case- or padding-varied
// queries resolve to stored keys instead of silently missing them. The value
// carries "Story" as a tag and "story" as a title word; both collapse to one
// stored key, which every query variant below must find.
func TestLookupTokenNormalizesQuery(t *testing.T) {
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: v2Value("Twinkle Story", "Story")},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteTokenShards(dir, events, 10, 1, "tip-a"); err != nil {
		t.Fatal(err)
	}

	for _, query := range []string{"story", "Story", " STORY ", "\tstory\n"} {
		got, err := LookupToken(dir, query)
		if err != nil || len(got) != 1 || got[0].Name != "alpha" || got[0].ClaimID != "c1" {
			t.Errorf("LookupToken(%q) = (%+v, %v), want the alpha pointer", query, got, err)
		}
	}

	// A token that genuinely has no pointer still reads as empty, not an error.
	if got, err := LookupToken(dir, "absent"); err != nil || len(got) != 0 {
		t.Errorf("LookupToken(absent) = (%+v, %v), want no pointers", got, err)
	}
}

func TestTokenShardsBound(t *testing.T) {
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: v2Value("Bound Term")},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteTokenShards(dir, events, 10, 3, "tip-a"); err != nil {
		t.Fatal(err)
	}

	if !TokenShardsBound(dir, 10, 3, "tip-a") {
		t.Error("bound view reports not bound at its own triple")
	}
	for _, tc := range []struct {
		height, trieHeight int64
		tip                string
	}{
		{11, 3, "tip-a"},
		{10, 4, "tip-a"},
		{10, 3, "tip-b"},
	} {
		if TokenShardsBound(dir, tc.height, tc.trieHeight, tc.tip) {
			t.Errorf("bound at (%d, %d, %s), want false", tc.height, tc.trieHeight, tc.tip)
		}
	}
	missing := filepath.Join(t.TempDir(), "trie")
	if TokenShardsBound(missing, 10, 3, "tip-a") {
		t.Error("missing view reports bound")
	}
}

// TestTokenShardSetCapsPerToken pins the eviction contract: a token with more
// than tokenRowCap claims keeps only the newest by height. The construction
// zero-pads claim ids so canonical order and height order agree, but the cap
// selects by height regardless of canonical order.
func TestTokenShardSetCapsPerToken(t *testing.T) {
	const total = tokenRowCap + 5
	var events []chain.Event
	for i := 0; i < total; i++ {
		events = append(events, chain.Event{
			Height:  int64(i + 1),
			Op:      opClaimName,
			Name:    "bulk",
			ClaimID: fmt.Sprintf("c%05d", i),
			Value:   v2Value("common"),
		})
	}

	dir := filepath.Join(t.TempDir(), "trie")
	set := NewTokenShardSet()
	set.Add(TokenRowsFrom(events))
	m, err := set.Write(dir, int64(total), int64(total), "tip-cap")
	if err != nil {
		t.Fatal(err)
	}
	if m.Count != tokenRowCap {
		t.Errorf("manifest count = %d, want %d: cap not enforced", m.Count, tokenRowCap)
	}

	got, err := LookupToken(dir, "common")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != tokenRowCap {
		t.Fatalf("LookupToken(common) returned %d rows, want %d", len(got), tokenRowCap)
	}
	maxHeight := int64(0)
	for _, p := range got {
		if p.Height < 6 {
			t.Errorf("evicted row survived: height %d, want all kept heights >= 6", p.Height)
		}
		if p.Height > maxHeight {
			maxHeight = p.Height
		}
	}
	if maxHeight != int64(total) {
		t.Errorf("newest kept height = %d, want %d", maxHeight, total)
	}
}
