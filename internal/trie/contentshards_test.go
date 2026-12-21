package trie

import (
	"crypto/sha256"
	"encoding/hex"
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

// fakeHash builds a 64-character hex string from a prefix, the shape real
// content sources carry. Tests never hardcode slot numbers: every assertion
// resolves through shardSlot.
func fakeHash(prefix string) string {
	if len(prefix) > 64 {
		panic("prefix longer than 64")
	}
	return prefix + strings.Repeat("0", 64-len(prefix))
}

// jsonValue wraps a sources object in the legacy JSON value shape, so tests
// carry values without pulling in protobuf.
func jsonValue(sources string) []byte {
	return []byte(`{"ver": "0.0.3", "sources": ` + sources + `}`)
}

func TestContentSlotDeterministic(t *testing.T) {
	for _, h := range []string{"aa", "bb", strings.Repeat("ff", 32)} {
		a := shardSlot(contentShardDomain, h, contentShardBits)
		b := shardSlot(contentShardDomain, h, contentShardBits)
		if a != b || a < 0 || a >= 1<<contentShardBits {
			t.Errorf("shardSlot(%q) = %d then %d, want stable in [0, %d)", h, a, b, 1<<contentShardBits)
		}
	}
}

// TestWriteContentShardsRoundTrip distributes pointers across slots and pins
// the whole view: whitelist (supports carry no pointer), dedup (an update
// repeating its original content adds no row), two kinds on one claim, malformed
// values skipped without wedging the write, rows sorted within each slot and
// placed by the production slot function, one file per occupied slot and nothing
// elsewhere, and lookups resolving each pointer back to its claim.
func TestWriteContentShardsRoundTrip(t *testing.T) {
	hashA, hashB, hashC := fakeHash("aa"), fakeHash("bb"), fakeHash("cc")
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: jsonValue(`{"lbry_sd_hash": "` + hashA + `"}`)},
		// Same content as the claim above: the pointer row must collapse.
		{Height: 2, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1", Value: jsonValue(`{"lbry_sd_hash": "` + hashA + `"}`)},
		// One claim declaring two kinds of content source.
		{Height: 3, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: jsonValue(`{"lbry_sd_hash": "` + hashB + `", "hash": "` + hashC + `"}`)},
		// A support must not declare content; if the whitelist leaks, this row
		// appears and the lookup below finds it.
		{Height: 4, Op: "support_claim", Name: "beta", ClaimID: "c2", Value: jsonValue(`{"lbry_sd_hash": "` + fakeHash("dd") + `"}`)},
		// A malformed value is skipped, not fatal.
		{Height: 5, Op: opClaimName, Name: "gamma", ClaimID: "c3", Value: []byte(`{"ver":`)},
		// No value at all: nothing to declare.
		{Height: 6, Op: opClaimName, Name: "delta", ClaimID: "c4"},
	}

	dir := filepath.Join(t.TempDir(), "trie")
	m, err := WriteContentShards(dir, events, 10, 3, "tip-a")
	if err != nil {
		t.Fatal(err)
	}
	if m.Format != ContentShardsFormat || m.Height != 10 || m.TrieHeight != 3 || m.TipHash != "tip-a" {
		t.Errorf("manifest = %+v, want format %s height 10 trie-height 3 tip tip-a", m, ContentShardsFormat)
	}
	if m.Bits != contentShardBits {
		t.Errorf("manifest bits = %d, want %d", m.Bits, contentShardBits)
	}
	if m.Count != 3 {
		t.Errorf("manifest count = %d, want 3 pointer rows", m.Count)
	}

	listed := make(map[int]bool)
	total := 0
	entries, err := os.ReadDir(ContentShardsDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		slot, ok := parseShardFileName(e.Name(), contentShardBits)
		if !ok {
			t.Errorf("unexpected file in content shards dir: %s", e.Name())
			continue
		}
		data, err := os.ReadFile(filepath.Join(ContentShardsDir(dir), e.Name()))
		if err != nil {
			t.Fatalf("read shard %s: %v", e.Name(), err)
		}
		if info, err := os.Stat(filepath.Join(ContentShardsDir(dir), e.Name())); err != nil || info.Mode().Perm() != 0o644 {
			t.Errorf("shard %s mode = %v, want 0644", e.Name(), info.Mode().Perm())
		}
		parts := strings.SplitN(string(data), "\n", 2)
		if len(parts) != 2 {
			t.Fatalf("shard %s has no body after its header", e.Name())
		}
		var header slotHeader
		if err := json.Unmarshal([]byte(parts[0]), &header); err != nil {
			t.Fatalf("decode shard %s header: %v", e.Name(), err)
		}
		sum := sha256.Sum256([]byte(parts[1]))
		if got := hex.EncodeToString(sum[:]); got != header.SHA256 {
			t.Errorf("shard %s hashes to %s, header says %s", e.Name(), got, header.SHA256)
		}
		var prev string
		rows := 0
		for _, line := range strings.Split(strings.TrimSpace(parts[1]), "\n") {
			var p ContentPointer
			if err := json.Unmarshal([]byte(line), &p); err != nil {
				t.Fatalf("decode row in %s: %v", e.Name(), err)
			}
			if prev != "" && p.Hash < prev {
				t.Errorf("shard %s rows not sorted by hash: %q before %q", e.Name(), prev, p.Hash)
			}
			prev = p.Hash
			if got := shardSlot(contentShardDomain, p.Hash, contentShardBits); got != slot {
				t.Errorf("row %q placed in slot %d, want %d", p.Hash, slot, got)
			}
			rows++
		}
		if rows != header.Count {
			t.Errorf("shard %s holds %d rows, its header says %d", e.Name(), rows, header.Count)
		}
		total += header.Count
		listed[slot] = true
	}
	if total != m.Count {
		t.Errorf("slot counts sum to %d, manifest says %d", total, m.Count)
	}
	if m.Slots != len(listed) {
		t.Errorf("manifest slots = %d, files on disk = %d", m.Slots, len(listed))
	}

	for slot := 0; slot < 1<<contentShardBits; slot++ {
		_, err := os.Stat(filepath.Join(ContentShardsDir(dir), shardFileName(contentShardBits, slot)))
		if listed[slot] && err != nil {
			t.Errorf("listed slot %d has no file", slot)
		}
		if !listed[slot] && err == nil {
			t.Errorf("unlisted slot %d has a file", slot)
		}
	}

	wantA := []ContentPointer{{Kind: "sdhash", Hash: hashA, Name: "alpha", ClaimID: "c1"}}
	got, err := LookupContent(dir, hashA)
	if err != nil || len(got) != 1 || got[0] != wantA[0] {
		t.Errorf("LookupContent(hashA) = (%+v, %v), want [%+v]", got, err, wantA[0])
	}
	wantB := ContentPointer{Kind: "sdhash", Hash: hashB, Name: "beta", ClaimID: "c2"}
	got, err = LookupContent(dir, hashB)
	if err != nil || len(got) != 1 || got[0] != wantB {
		t.Errorf("LookupContent(hashB) = (%+v, %v), want [%+v]", got, err, wantB)
	}
	wantC := ContentPointer{Kind: "hash", Hash: hashC, Name: "beta", ClaimID: "c2"}
	got, err = LookupContent(dir, hashC)
	if err != nil || len(got) != 1 || got[0] != wantC {
		t.Errorf("LookupContent(hashC) = (%+v, %v), want [%+v]", got, err, wantC)
	}
	if got, err := LookupContent(dir, fakeHash("dd")); err != nil || len(got) != 0 {
		t.Errorf("LookupContent(support hash) = (%+v, %v), want no pointers", got, err)
	}
	if got, err := LookupContent(dir, fakeHash("zz")); err != nil || len(got) != 0 {
		t.Errorf("LookupContent(unknown hash) = (%+v, %v), want no pointers", got, err)
	}
}

// TestContentShardSetAddAcrossSplitsMatchesOneShot decodes the same events as
// one set and as two halves folded together: the fold must produce exactly the
// rows one derivation over the union produces, including a duplicate pair split
// across the halves -- the shape a range boundary creates in the daemon. The
// event set keeps the whitelist, dedup, malformed-skip, and empty-value cases,
// and both paths must commit identical slot files and manifests.
func TestContentShardSetAddAcrossSplitsMatchesOneShot(t *testing.T) {
	hashA, hashB := fakeHash("aa"), fakeHash("bb")
	// hashA's claim updates in a later range than its original: the duplicate
	// must collapse across the split exactly as one derivation would.
	first := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: jsonValue(`{"lbry_sd_hash": "` + hashA + `"}`)},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: jsonValue(`{"hash": "` + hashB + `"}`)},
	}
	second := []chain.Event{
		{Height: 3, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1", Value: jsonValue(`{"lbry_sd_hash": "` + hashA + `"}`)},
		// A support and a malformed value declare no pointer: both are skipped.
		{Height: 4, Op: "support_claim", Name: "gamma", ClaimID: "c3", Value: jsonValue(`{"lbry_sd_hash": "` + fakeHash("cc") + `"}`)},
		{Height: 5, Op: opClaimName, Name: "delta", ClaimID: "c4", Value: []byte(`{"ver":`)},
	}
	dirSplit := filepath.Join(t.TempDir(), "trie-split")
	split := NewContentShardSet()
	split.Add(ContentRowsFrom(first))
	split.Add(ContentRowsFrom(second))
	mSplit, err := split.Write(dirSplit, 10, 3, "tip-x")
	if err != nil {
		t.Fatal(err)
	}

	dirWhole := filepath.Join(t.TempDir(), "trie-whole")
	all := append(append([]chain.Event{}, first...), second...)
	mWhole, err := WriteContentShards(dirWhole, all, 10, 3, "tip-x")
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(*mSplit, *mWhole) {
		t.Errorf("split manifest = %+v, want %+v", *mSplit, *mWhole)
	}
	if mSplit.Count != 2 {
		t.Errorf("manifest count = %d, want 2: duplicate collapsed, support and malformed skipped", mSplit.Count)
	}

	// Every slot file byte-identical between the two commits.
	splitDir := ContentShardsDir(dirSplit)
	wholeDir := ContentShardsDir(dirWhole)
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

	// Recommitting with no new rows commits identical bytes again.
	mAgain, err := split.Write(dirSplit, 10, 3, "tip-x")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*mAgain, *mSplit) {
		t.Errorf("recommit manifest = %+v, want %+v", *mAgain, *mSplit)
	}
}

func TestContentShardSetGrownSlotRecommits(t *testing.T) {
	hashA := fakeHash("aa")
	dir := filepath.Join(t.TempDir(), "trie-seq")
	set := NewContentShardSet()
	set.Add(ContentRowsFrom([]chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: jsonValue(`{"lbry_sd_hash": "` + hashA + `"}`)},
	}))
	if _, err := set.Write(dir, 5, 1, "tip-1"); err != nil {
		t.Fatal(err)
	}
	// The same slot gains a second row for the same hash: the commit must
	// re-marshal that slot instead of keeping its recorded file.
	set.Add(ContentRowsFrom([]chain.Event{
		{Height: 6, Op: opUpdateClaim, Name: "delta", ClaimID: "c4", Value: jsonValue(`{"lbry_sd_hash": "` + hashA + `"}`)},
	}))
	m, err := set.Write(dir, 6, 2, "tip-2")
	if err != nil {
		t.Fatal(err)
	}
	if m.Count != 2 {
		t.Errorf("manifest count = %d, want 2", m.Count)
	}
	got, err := LookupContent(dir, hashA)
	if err != nil || len(got) != 2 {
		t.Errorf("LookupContent after grow = (%+v, %v), want two pointers", got, err)
	}
}

// TestWriteContentShardsPrunesUnoccupied proves a slot whose last pointer row
// left loses its file: the directory holds exactly one file per occupied slot
// after a rewrite.
func TestWriteContentShardsPrunesUnoccupied(t *testing.T) {
	keep := fakeHash("aa")
	var drop string
	for _, p := range []string{"bb", "cc", "dd", "ee", "ff"} {
		if shardSlot(contentShardDomain, fakeHash(p), contentShardBits) != shardSlot(contentShardDomain, keep, contentShardBits) {
			drop = fakeHash(p)
			break
		}
	}
	if drop == "" {
		t.Fatal("no candidate hash lands in a different slot")
	}

	dir := filepath.Join(t.TempDir(), "trie")
	both := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: jsonValue(`{"lbry_sd_hash": "` + keep + `"}`)},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: jsonValue(`{"lbry_sd_hash": "` + drop + `"}`)},
	}
	if _, err := WriteContentShards(dir, both, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	dropSlot := shardSlot(contentShardDomain, drop, contentShardBits)
	dropPath := filepath.Join(ContentShardsDir(dir), shardFileName(contentShardBits, dropSlot))
	if _, err := os.Stat(dropPath); err != nil {
		t.Fatalf("drop slot file missing before prune: %v", err)
	}

	only := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: jsonValue(`{"lbry_sd_hash": "` + keep + `"}`)},
	}
	if _, err := WriteContentShards(dir, only, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dropPath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("pruned slot file stat = %v, want not-exist", err)
	}
	if got, err := LookupContent(dir, drop); err != nil || len(got) != 0 {
		t.Errorf("LookupContent(pruned hash) = (%+v, %v), want no pointers", got, err)
	}
	if got, err := LookupContent(dir, keep); err != nil || len(got) != 1 {
		t.Errorf("LookupContent(kept hash) = (%+v, %v), want one pointer", got, err)
	}
}

// TestWriteContentShardsSkipUnchanged pins the skip contract: an unchanged slot
// keeps the file on disk, a missing one is rewritten, and a changed row in an
// occupied slot rewrites it -- repairing tampering only when its content
// actually changes, never by an unchanged rewrite.
func TestWriteContentShardsSkipUnchanged(t *testing.T) {
	hashA, hashB := fakeHash("aa"), fakeHash("bb")
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: jsonValue(`{"lbry_sd_hash": "` + hashA + `"}`)},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: jsonValue(`{"lbry_sd_hash": "` + hashB + `"}`)},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteContentShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}

	slotA := shardSlot(contentShardDomain, hashA, contentShardBits)
	slotB := shardSlot(contentShardDomain, hashB, contentShardBits)
	pathA := filepath.Join(ContentShardsDir(dir), shardFileName(contentShardBits, slotA))
	pathB := filepath.Join(ContentShardsDir(dir), shardFileName(contentShardBits, slotB))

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
	if _, err := WriteContentShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupContent(dir, hashA); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("tampered slot after unchanged rewrite: err = %v, want hash mismatch", err)
	}

	// Delete slot B's file and rewrite identical coverage: the missing file is
	// rewritten even though its recorded sha256 still matches.
	if err := os.Remove(pathB); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteContentShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if got, err := LookupContent(dir, hashB); err != nil || len(got) != 1 {
		t.Errorf("LookupContent after restoring missing slot = (%+v, %v), want one pointer", got, err)
	}

	// Change a row inside the tampered slot -- same hash, different claim id --
	// so its sha256 changes: the rewrite replaces the file and repairs it.
	changed := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c9", Value: jsonValue(`{"lbry_sd_hash": "` + hashA + `"}`)},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: jsonValue(`{"lbry_sd_hash": "` + hashB + `"}`)},
	}
	if _, err := WriteContentShards(dir, changed, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	got, err := LookupContent(dir, hashA)
	if err != nil || len(got) != 1 || got[0].ClaimID != "c9" {
		t.Errorf("LookupContent(changed row) = (%+v, %v), want the c9 pointer", got, err)
	}
}

// TestLookupContent pins the reader contract: a hash with no pointer returns
// nothing rather than an error; a tampered slot file is never trusted; a
// missing manifest fails the lookup.
func TestLookupContent(t *testing.T) {
	hashA := fakeHash("aa")
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: jsonValue(`{"lbry_sd_hash": "` + hashA + `"}`)},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteContentShards(dir, events, 10, 1, "tip-a"); err != nil {
		t.Fatal(err)
	}

	got, err := LookupContent(dir, hashA)
	if err != nil || len(got) != 1 || got[0].Name != "alpha" || got[0].ClaimID != "c1" {
		t.Fatalf("LookupContent(hashA) = (%+v, %v), want the alpha pointer", got, err)
	}

	slot := shardSlot(contentShardDomain, hashA, contentShardBits)
	path := filepath.Join(ContentShardsDir(dir), shardFileName(contentShardBits, slot))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-2] ^= 0xFF
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupContent(dir, hashA); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("tampered slot: err = %v, want hash mismatch", err)
	}

	// A manifest whose layout disagrees with the writer's must fail loudly;
	// trusting its bits would resolve keys into a different slot and miss
	// silently.
	md, err := os.ReadFile(ContentShardsManifestPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var m ShardManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatal(err)
	}
	m.Bits = contentShardBits + 1
	tampered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ContentShardsManifestPath(dir), tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupContent(dir, hashA); err == nil {
		t.Error("tampered bits: want an error, got a silent miss")
	}

	if err := os.Remove(ContentShardsManifestPath(dir)); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupContent(dir, hashA); err == nil {
		t.Error("missing manifest: want an error")
	}
}

// TestContentShardsBound pins the binding check the daemon reconciles against:
// bound only to the exact checkpoint triple, and false for a missing view.
func TestContentShardsBound(t *testing.T) {
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: jsonValue(`{"lbry_sd_hash": "` + fakeHash("aa") + `"}`)},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteContentShards(dir, events, 10, 3, "tip-a"); err != nil {
		t.Fatal(err)
	}

	if !ContentShardsBound(dir, 10, 3, "tip-a") {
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
		if ContentShardsBound(dir, tc.height, tc.trieHeight, tc.tip) {
			t.Errorf("bound at (%d, %d, %s), want false", tc.height, tc.trieHeight, tc.tip)
		}
	}
	missing := filepath.Join(t.TempDir(), "trie")
	if ContentShardsBound(missing, 10, 3, "tip-a") {
		t.Error("missing view reports bound")
	}
}
