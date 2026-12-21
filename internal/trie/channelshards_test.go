package trie

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

// fakeChannel builds a distinct 20-byte channel claim ID from n: byte i of the
// id is i+n, so candidates enumerate deterministically and display order differs
// from internal order (a representation drift cannot hide behind a palindrome).
// The signature filler never matters -- the view records the claimed linkage.
func fakeChannel(n byte) [20]byte {
	var id [20]byte
	for i := range id {
		id[i] = byte(i + int(n))
	}
	return id
}

// signedEnvelope lays a claim value out the way the chain carries a channel-
// signed modern value: version byte 0x01, the 20-byte channel claim ID chid, a
// filler signature, then the v2 metadata body of an unsigned envelope. The
// signature is never verified -- decoding records the claimed linkage only.
func signedEnvelope(chid [20]byte, title string) []byte {
	body := v2Value(title)[1:] // strip the unsigned envelope marker
	out := []byte{0x01}
	out = append(out, chid[:]...)
	out = append(out, make([]byte, 64)...)
	return append(out, body...)
}

func TestWriteChannelShardsRoundTrip(t *testing.T) {
	chA := fakeChannel(1)
	chB := fakeChannel(2)
	keyA := chain.DisplayID(chA[:])
	keyB := chain.DisplayID(chB[:])
	events := []chain.Event{
		// alpha signs under channel A, then updates: the update re-signs with the
		// same channel claim ID and folds to the newest height.
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: signedEnvelope(chA, "First")},
		{Height: 2, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1", Value: signedEnvelope(chA, "Second")},
		// beta signs under channel B.
		{Height: 3, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: signedEnvelope(chB, "Beta")},
		// A support carries no linkage of its own, even signed: skipped.
		{Height: 4, Op: "support_claim", Name: "alpha", ClaimID: "c1", Value: signedEnvelope(chA, "Support")},
		// gamma predates the envelope era: unsigned and JSON name no channel.
		{Height: 5, Op: opClaimName, Name: "gamma", ClaimID: "c3", Value: v2Value("Unsigned Era")},
		{Height: 6, Op: opClaimName, Name: "delta", ClaimID: "c4", Value: []byte(`{"ver": "0.0.3", "title": "Legacy Era"}`)},
		// epsilon's value is bytes no decoder accepts: skipped, not fatal.
		{Height: 7, Op: opClaimName, Name: "epsilon", ClaimID: "c5", Value: []byte{0xFF, 0xFF, 0xFF}},
	}

	dir := filepath.Join(t.TempDir(), "trie")
	m, err := WriteChannelShards(dir, events, 7, 7, fakeHash("ee"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Format != ChannelShardsFormat {
		t.Errorf("manifest format = %q, want %q", m.Format, ChannelShardsFormat)
	}
	if m.Height != 7 || m.TrieHeight != 7 || m.TipHash != fakeHash("ee") {
		t.Errorf("manifest bound = (%d, %d, %s), want (7, 7, %s)", m.Height, m.TrieHeight, m.TipHash, fakeHash("ee"))
	}
	if m.Bits != channelShardBits {
		t.Errorf("manifest bits = %d, want %d", m.Bits, channelShardBits)
	}
	// alpha folds to one row at height 2 under channel A, beta one under B: two
	// total. Supports, the unsigned value, the JSON value, and the malformed
	// bytes add nothing.
	if m.Count != 2 {
		t.Errorf("manifest count = %d, want 2", m.Count)
	}

	want := []ChannelPointer{
		{Channel: keyA, ClaimID: "c1", Name: "alpha", Height: 2},
		{Channel: keyB, ClaimID: "c2", Name: "beta", Height: 3},
	}
	for _, w := range want {
		got, err := LookupChannel(dir, w.Channel)
		if err != nil || len(got) != 1 {
			t.Fatalf("LookupChannel(%s) = (%+v, %v), want one pointer", w.Channel, got, err)
		}
		if got[0] != w {
			t.Errorf("LookupChannel(%s)[0] = %+v, want %+v (fold keeps the newest height)", w.Channel, got[0], w)
		}
		file := shardFileName(channelShardBits, shardSlot(channelShardDomain, w.Channel, channelShardBits))
		data, err := os.ReadFile(filepath.Join(ChannelShardsDir(dir), file))
		if err != nil {
			t.Fatalf("slot file %s missing: %v", file, err)
		}
		if !strings.Contains(string(data), w.Name) || !strings.Contains(string(data), w.ClaimID) {
			t.Errorf("slot file %s does not contain the %q row for %s/%s", file, w.Name, w.Channel, w.ClaimID)
		}
	}

	// An unknown channel reads as no rows, not an error.
	absentID := fakeChannel(9)
	if got, err := LookupChannel(dir, chain.DisplayID(absentID[:])); err != nil || len(got) != 0 {
		t.Errorf("LookupChannel(absent) = (%+v, %v), want no pointers", got, err)
	}

	// The structural contract over every slot file: rows place by the view's own
	// placement function, stay sorted, and carry one row per item.
	occupied, total := verifyShardFiles(t, ChannelShardsDir(dir), channelShardBits, func(name string, slot int, body []byte) int {
		var rows []ChannelPointer
		dec := json.NewDecoder(bytes.NewReader(body))
		for dec.More() {
			var p ChannelPointer
			if err := dec.Decode(&p); err != nil {
				t.Fatalf("decode row in %s: %v", name, err)
			}
			if got := shardSlot(channelShardDomain, p.Channel, channelShardBits); got != slot {
				t.Errorf("row for channel %s sits in %s (slot %d), placement says %d", p.Channel, name, slot, got)
			}
			if len(rows) > 0 {
				prev := rows[len(rows)-1]
				if lessChannelPointer(p, prev) {
					t.Errorf("row order in %s: %+v follows %+v, want sorted", name, p, prev)
				}
				if p.Channel == prev.Channel && p.ClaimID == prev.ClaimID {
					t.Errorf("duplicate item under channel %s in %s: %+v", p.Channel, name, p)
				}
			}
			rows = append(rows, p)
		}
		return len(rows)
	})
	if total != 2 {
		t.Errorf("slot rows = %d, want 2", total)
	}
	slotA := shardSlot(channelShardDomain, keyA, channelShardBits)
	slotB := shardSlot(channelShardDomain, keyB, channelShardBits)
	wantSlots := 2
	if slotA == slotB {
		wantSlots = 1
	}
	if len(occupied) != wantSlots {
		t.Errorf("occupied slots = %d, want %d", len(occupied), wantSlots)
	}
	if !occupied[slotA] || !occupied[slotB] {
		t.Errorf("expected channel slots %d/%d not occupied, got %v", slotA, slotB, occupied)
	}
}

func TestChannelShardSetAddAcrossSplitsMatchesOneShot(t *testing.T) {
	// alpha's update lands in the later range than its original under the same
	// channel: the duplicate must collapse across the split exactly as one
	// derivation would.
	chA := fakeChannel(1)
	keyA := chain.DisplayID(chA[:])
	first := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: signedEnvelope(chA, "One")},
	}
	second := []chain.Event{
		{Height: 2, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1", Value: signedEnvelope(chA, "Two")},
		// A support and a malformed value declare no linkage: both skipped.
		{Height: 3, Op: "support_claim", Name: "gamma", ClaimID: "c3", Value: signedEnvelope(chA, "Support")},
		{Height: 4, Op: opClaimName, Name: "delta", ClaimID: "c4", Value: []byte{0xFF, 0xFF, 0xFF}},
	}

	dirSplit := filepath.Join(t.TempDir(), "trie-split")
	split := NewChannelShardSet()
	split.Add(ChannelRowsFrom(first))
	split.Add(ChannelRowsFrom(second))
	mSplit, err := split.Write(dirSplit, 10, 2, "tip-x")
	if err != nil {
		t.Fatal(err)
	}

	dirWhole := filepath.Join(t.TempDir(), "trie-whole")
	all := append(append([]chain.Event{}, first...), second...)
	mWhole, err := WriteChannelShards(dirWhole, all, 10, 2, "tip-x")
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(*mSplit, *mWhole) {
		t.Errorf("split manifest = %+v, want %+v", *mSplit, *mWhole)
	}
	// alpha contributes one folded row at the update's height: the duplicate,
	// support, and malformed value add nothing.
	if mSplit.Count != 1 {
		t.Errorf("manifest count = %d, want 1: duplicate collapsed, support and malformed skipped", mSplit.Count)
	}

	// Every slot file byte-identical between the two commits.
	splitDir := ChannelShardsDir(dirSplit)
	wholeDir := ChannelShardsDir(dirWhole)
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
	got, err := LookupChannel(dirSplit, keyA)
	if err != nil || len(got) != 1 || got[0].Height != 2 {
		t.Errorf("folded row across split = (%+v, %v), want height 2", got, err)
	}

	// Recommitting with no new rows commits identical bytes again.
	mAgain, err := split.Write(dirSplit, 10, 2, "tip-x")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*mAgain, *mSplit) {
		t.Errorf("recommit manifest = %+v, want %+v", *mAgain, *mSplit)
	}
}

// TestChannelShardSetGrownSlotRecommits pins that a slot gaining a second item
// under the same channel is rewritten instead of kept as-is.
func TestChannelShardSetGrownSlotRecommits(t *testing.T) {
	chA := fakeChannel(1)
	dir := filepath.Join(t.TempDir(), "trie-seq")
	set := NewChannelShardSet()
	set.Add(ChannelRowsFrom([]chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: signedEnvelope(chA, "One")},
	}))
	if _, err := set.Write(dir, 5, 1, "tip-1"); err != nil {
		t.Fatal(err)
	}
	set.Add(ChannelRowsFrom([]chain.Event{
		{Height: 6, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: signedEnvelope(chA, "Two")},
	}))
	m, err := set.Write(dir, 6, 2, "tip-2")
	if err != nil {
		t.Fatal(err)
	}
	// One channel under two items: both pointers share one slot.
	if m.Count != 2 {
		t.Errorf("manifest count = %d, want 2 (one channel, two items)", m.Count)
	}
	got, err := LookupChannel(dir, chain.DisplayID(chA[:]))
	if err != nil || len(got) != 2 {
		t.Errorf("LookupChannel after grow = (%+v, %v), want two pointers", got, err)
	}
}

func TestWriteChannelShardsPrunesUnoccupied(t *testing.T) {
	// Channel keys hash independently, so the drop candidate must land in a
	// different slot than the keep channel.
	chA := fakeChannel(1)
	keyA := chain.DisplayID(chA[:])
	var chB [20]byte
	found := false
	for n := byte(2); n < 40; n++ {
		cand := fakeChannel(n)
		if shardSlot(channelShardDomain, chain.DisplayID(cand[:]), channelShardBits) !=
			shardSlot(channelShardDomain, keyA, channelShardBits) {
			chB = cand
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no candidate channel lands in a different slot")
	}
	keyB := chain.DisplayID(chB[:])

	dir := filepath.Join(t.TempDir(), "trie")
	both := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: signedEnvelope(chA, "Alpha")},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: signedEnvelope(chB, "Beta")},
	}
	if _, err := WriteChannelShards(dir, both, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	dropSlot := shardSlot(channelShardDomain, keyB, channelShardBits)
	dropPath := filepath.Join(ChannelShardsDir(dir), shardFileName(channelShardBits, dropSlot))
	if _, err := os.Stat(dropPath); err != nil {
		t.Fatalf("drop slot file missing before prune: %v", err)
	}

	only := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: signedEnvelope(chA, "Alpha")},
	}
	if _, err := WriteChannelShards(dir, only, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dropPath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("pruned slot file stat = %v, want not-exist", err)
	}
	if got, err := LookupChannel(dir, keyB); err != nil || len(got) != 0 {
		t.Errorf("LookupChannel(pruned channel) = (%+v, %v), want no pointers", got, err)
	}
	if got, err := LookupChannel(dir, keyA); err != nil || len(got) != 1 {
		t.Errorf("LookupChannel(kept channel) = (%+v, %v), want one pointer", got, err)
	}
}

// TestWriteChannelShardsSkipUnchanged pins the skip contract: an unchanged slot
// keeps the file on disk, a missing one is rewritten, and a changed row in an
// occupied slot rewrites it -- repairing tampering only when its content
// actually changes, never by an unchanged rewrite.
func TestWriteChannelShardsSkipUnchanged(t *testing.T) {
	chA := fakeChannel(1)
	keyA := chain.DisplayID(chA[:])
	var chB [20]byte
	found := false
	for n := byte(2); n < 40; n++ {
		cand := fakeChannel(n)
		if shardSlot(channelShardDomain, chain.DisplayID(cand[:]), channelShardBits) !=
			shardSlot(channelShardDomain, keyA, channelShardBits) {
			chB = cand
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no candidate channel lands in a different slot")
	}
	keyB := chain.DisplayID(chB[:])

	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: signedEnvelope(chA, "Alpha")},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: signedEnvelope(chB, "Beta")},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteChannelShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}

	slotA := shardSlot(channelShardDomain, keyA, channelShardBits)
	slotB := shardSlot(channelShardDomain, keyB, channelShardBits)
	pathA := filepath.Join(ChannelShardsDir(dir), shardFileName(channelShardBits, slotA))
	pathB := filepath.Join(ChannelShardsDir(dir), shardFileName(channelShardBits, slotB))

	// Tamper with slot A, then rewrite identical coverage: the skip path trusts
	// the recorded sha256, not the file's integrity, so the tamper survives and
	// lookup fails loudly.
	tamperBody(t, pathA)
	if _, err := WriteChannelShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupChannel(dir, keyA); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("tampered slot after unchanged rewrite: err = %v, want hash mismatch", err)
	}

	// Delete slot B's file and rewrite identical coverage: the missing file is
	// rewritten even though its recorded sha256 still matches.
	if err := os.Remove(pathB); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteChannelShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if got, err := LookupChannel(dir, keyB); err != nil || len(got) != 1 {
		t.Errorf("LookupChannel after restoring missing slot = (%+v, %v), want one pointer", got, err)
	}

	// Change a row inside the tampered slot -- same channel, different item -- so
	// its sha256 changes: the rewrite replaces the file and repairs it.
	changed := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c9", Value: signedEnvelope(chA, "Alpha")},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: signedEnvelope(chB, "Beta")},
	}
	if _, err := WriteChannelShards(dir, changed, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	got, err := LookupChannel(dir, keyA)
	if err != nil || len(got) != 1 || got[0].ClaimID != "c9" {
		t.Errorf("LookupChannel(changed row) = (%+v, %v), want the c9 pointer", got, err)
	}
}

// TestLookupChannel pins the reader contract: a tampered slot file is never
// trusted; a manifest whose layout disagrees with the writer's fails loudly
// rather than resolving keys into a different slot; a missing manifest fails.
func TestLookupChannel(t *testing.T) {
	chA := fakeChannel(1)
	keyA := chain.DisplayID(chA[:])
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: signedEnvelope(chA, "Reader")},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteChannelShards(dir, events, 10, 1, "tip-a"); err != nil {
		t.Fatal(err)
	}

	got, err := LookupChannel(dir, keyA)
	if err != nil || len(got) != 1 || got[0].Name != "alpha" || got[0].ClaimID != "c1" {
		t.Fatalf("LookupChannel = (%+v, %v), want the alpha pointer", got, err)
	}

	slot := shardSlot(channelShardDomain, keyA, channelShardBits)
	path := filepath.Join(ChannelShardsDir(dir), shardFileName(channelShardBits, slot))
	tamperBody(t, path)
	if _, err := LookupChannel(dir, keyA); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("tampered slot: err = %v, want hash mismatch", err)
	}

	// A slot file that is not on disk reads as no pointers rather than an error;
	// the daemon rebuilds an inconsistent view from verified coverage.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got, err := LookupChannel(dir, keyA); err != nil || len(got) != 0 {
		t.Errorf("LookupChannel(missing slot file) = (%+v, %v), want no pointers", got, err)
	}

	// A manifest whose layout disagrees with the writer's must fail loudly;
	// trusting its bits would resolve channels into a different slot and miss
	// silently.
	md, err := os.ReadFile(ChannelShardsManifestPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var m ShardManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatal(err)
	}
	m.Bits = channelShardBits + 1
	tampered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ChannelShardsManifestPath(dir), tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupChannel(dir, keyA); err == nil {
		t.Error("tampered bits: want an error, got a silent miss")
	}

	if err := os.Remove(ChannelShardsManifestPath(dir)); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupChannel(dir, keyA); err == nil {
		t.Error("missing manifest: want an error")
	}
}

// TestChannelShardsBound pins the binding check the daemon reconciles against:
// bound only to the exact checkpoint triple, and false for a missing view.
func TestChannelShardsBound(t *testing.T) {
	chA := fakeChannel(1)
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: signedEnvelope(chA, "Bound")},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteChannelShards(dir, events, 10, 3, "tip-a"); err != nil {
		t.Fatal(err)
	}

	if !ChannelShardsBound(dir, 10, 3, "tip-a") {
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
		if ChannelShardsBound(dir, tc.height, tc.trieHeight, tc.tip) {
			t.Errorf("bound at (%d, %d, %s), want false", tc.height, tc.trieHeight, tc.tip)
		}
	}
	missing := filepath.Join(t.TempDir(), "trie")
	if ChannelShardsBound(missing, 10, 3, "tip-a") {
		t.Error("missing view reports bound")
	}
}
