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
	"go.lumeweb.com/lbry-claimer/internal/claim"
)

// uriValue hand-builds a v2 claim value on the wire -- an unsigned envelope
// (0x00 marker) wrapping one stream source whose url field carries s. The field
// numbers come from the generated types code: Claim.stream 1, Stream.source 1,
// Source.url 5; the Claim_Stream wrapper is interface-only and adds no wire
// message. The trie tests avoid protobuf imports on purpose, so the wire is
// built by hand; TestUriValueCarriesSourceURL pins the helper's knowledge before
// any view test leans on it. Strings stay under 128 bytes so single-byte lengths
// hold.
func uriValue(url string) []byte {
	innerSrc := []byte{0x2a, byte(len(url))}
	innerSrc = append(innerSrc, url...)
	innerStream := []byte{0x0a, byte(len(innerSrc))}
	innerStream = append(innerStream, innerSrc...)
	return append([]byte{0x00, 0x0a, byte(len(innerStream))}, innerStream...)
}

// TestUriValueCarriesSourceURL pins the helper's wire knowledge: the hand-built
// unsigned envelope decodes to MetaOK with the url on ValueMeta.URI. If a field
// number drifts, this fails first and points here.
func TestUriValueCarriesSourceURL(t *testing.T) {
	m, status := claim.Decode(uriValue("ipfs://QmExample"))
	if status != claim.MetaOK || m == nil || m.URI != "ipfs://QmExample" {
		t.Fatalf("Decode(uriValue) = (%+v, %v), want MetaOK with the url", m, status)
	}
}

// TestWriteURIShardsRoundTrip distributes pointers across slots and pins the
// whole view: whitelist (supports carry no pointer), dedup (an update repeating
// its original url adds no row), two claims on one url both returned, malformed
// values skipped without wedging the write, url-less values skipped, rows sorted
// within each slot and placed by the production slot function, one file per
// occupied slot and nothing elsewhere, lookups resolving each pointer back to
// its claim, and a case variant of a stored url matching nothing.
func TestWriteURIShardsRoundTrip(t *testing.T) {
	urlA, urlB := "ipfs://alpha", "ipfs://beta"
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: uriValue(urlA)},
		// Same url as the claim above: the pointer row must collapse.
		{Height: 2, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1", Value: uriValue(urlA)},
		// A second claim declaring the same url: both rows must survive and a
		// lookup must return both.
		{Height: 3, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: uriValue(urlA)},
		// A third claim on its own url.
		{Height: 4, Op: opClaimName, Name: "gamma", ClaimID: "c3", Value: uriValue(urlB)},
		// A support must not carry a pointer; if the whitelist leaks, this row
		// appears and the lookup below finds it.
		{Height: 5, Op: "support_claim", Name: "gamma", ClaimID: "c3", Value: uriValue("ipfs://delta")},
		// A malformed value is skipped, not fatal.
		{Height: 6, Op: opClaimName, Name: "delta", ClaimID: "c4", Value: []byte(`{"ver":`)},
		// No value at all: nothing to declare.
		{Height: 7, Op: opClaimName, Name: "epsilon", ClaimID: "c5"},
		// A v2 claim without a source url declares no pointer.
		{Height: 8, Op: opClaimName, Name: "zeta", ClaimID: "c6", Value: v2Value("title only")},
	}

	dir := filepath.Join(t.TempDir(), "trie")
	m, err := WriteURIShards(dir, events, 10, 3, "tip-a")
	if err != nil {
		t.Fatal(err)
	}
	if m.Format != UriShardsFormat || m.Height != 10 || m.TrieHeight != 3 || m.TipHash != "tip-a" {
		t.Errorf("manifest = %+v, want format %s height 10 trie-height 3 tip tip-a", m, UriShardsFormat)
	}
	if m.Bits != uriShardBits {
		t.Errorf("manifest bits = %d, want %d", m.Bits, uriShardBits)
	}
	if m.Count != 3 {
		t.Errorf("manifest count = %d, want 3 pointer rows", m.Count)
	}

	listed := make(map[int]bool)
	total := 0
	entries, err := os.ReadDir(UriShardsDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		slot, ok := parseShardFileName(e.Name(), uriShardBits)
		if !ok {
			t.Errorf("unexpected file in uri shards dir: %s", e.Name())
			continue
		}
		data, err := os.ReadFile(filepath.Join(UriShardsDir(dir), e.Name()))
		if err != nil {
			t.Fatalf("read shard %s: %v", e.Name(), err)
		}
		if info, err := os.Stat(filepath.Join(UriShardsDir(dir), e.Name())); err != nil || info.Mode().Perm() != 0o644 {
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
			var p UriPointer
			if err := json.Unmarshal([]byte(line), &p); err != nil {
				t.Fatalf("decode row in %s: %v", e.Name(), err)
			}
			if prev != "" && p.URI < prev {
				t.Errorf("shard %s rows not sorted by uri: %q before %q", e.Name(), prev, p.URI)
			}
			prev = p.URI
			if got := shardSlot(uriShardDomain, p.URI, uriShardBits); got != slot {
				t.Errorf("row %q placed in slot %d, want %d", p.URI, slot, got)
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

	for slot := 0; slot < 1<<uriShardBits; slot++ {
		_, err := os.Stat(filepath.Join(UriShardsDir(dir), shardFileName(uriShardBits, slot)))
		if listed[slot] && err != nil {
			t.Errorf("listed slot %d has no file", slot)
		}
		if !listed[slot] && err == nil {
			t.Errorf("unlisted slot %d has a file", slot)
		}
	}

	got, err := LookupURI(dir, urlA)
	want := []UriPointer{
		{URI: urlA, Name: "alpha", ClaimID: "c1"},
		{URI: urlA, Name: "beta", ClaimID: "c2"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("LookupURI(urlA) = (%+v, %v), want [%+v]", got, err, want)
	}
	got, err = LookupURI(dir, urlB)
	want = []UriPointer{{URI: urlB, Name: "gamma", ClaimID: "c3"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("LookupURI(urlB) = (%+v, %v), want [%+v]", got, err, want)
	}
	// The support's url must not appear: the whitelist holds.
	if got, err := LookupURI(dir, "ipfs://delta"); err != nil || len(got) != 0 {
		t.Errorf("LookupURI(support url) = (%+v, %v), want no pointers", got, err)
	}
	// A case variant of a stored url is a different key: nothing matches. This
	// fails against any folding of case in storage or lookup.
	if got, err := LookupURI(dir, strings.ToUpper(urlA)); err != nil || len(got) != 0 {
		t.Errorf("LookupURI(case variant) = (%+v, %v), want no pointers", got, err)
	}
	if got, err := LookupURI(dir, "ipfs://unknown"); err != nil || len(got) != 0 {
		t.Errorf("LookupURI(unknown url) = (%+v, %v), want no pointers", got, err)
	}
}

// TestUriShardSetAddAcrossSplitsMatchesOneShot decodes the same events as one
// set and as two halves folded together: the fold must produce exactly the rows
// one derivation over the union produces, including a duplicate pair split
// across the halves -- the shape a range boundary creates in the daemon. Both
// paths must commit identical slot files and manifests.
func TestUriShardSetAddAcrossSplitsMatchesOneShot(t *testing.T) {
	urlA, urlB := "ipfs://alpha", "ipfs://beta"
	// urlA's claim updates in a later range than its original: the duplicate
	// must collapse across the split exactly as one derivation would.
	first := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: uriValue(urlA)},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: uriValue(urlB)},
	}
	second := []chain.Event{
		{Height: 3, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1", Value: uriValue(urlA)},
		// A support and a malformed value declare no pointer: both skipped.
		{Height: 4, Op: "support_claim", Name: "gamma", ClaimID: "c3", Value: uriValue("ipfs://cc")},
		{Height: 5, Op: opClaimName, Name: "delta", ClaimID: "c4", Value: []byte(`{"ver":`)},
	}
	dirSplit := filepath.Join(t.TempDir(), "trie-split")
	split := NewUriShardSet()
	split.Add(URIRowsFrom(first))
	split.Add(URIRowsFrom(second))
	mSplit, err := split.Write(dirSplit, 10, 3, "tip-x")
	if err != nil {
		t.Fatal(err)
	}

	dirWhole := filepath.Join(t.TempDir(), "trie-whole")
	all := append(append([]chain.Event{}, first...), second...)
	mWhole, err := WriteURIShards(dirWhole, all, 10, 3, "tip-x")
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(*mSplit, *mWhole) {
		t.Errorf("split manifest = %+v, want %+v", *mSplit, *mWhole)
	}
	if mSplit.Count != 2 {
		t.Errorf("manifest count = %d, want 2: duplicate collapsed, support and malformed skipped", mSplit.Count)
	}

	splitDir := UriShardsDir(dirSplit)
	wholeDir := UriShardsDir(dirWhole)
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

	mAgain, err := split.Write(dirSplit, 10, 3, "tip-x")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*mAgain, *mSplit) {
		t.Errorf("recommit manifest = %+v, want %+v", *mAgain, *mSplit)
	}
}

// TestWriteURIShardsPrunesUnoccupied proves a slot whose last pointer row left
// loses its file: the directory holds exactly one file per occupied slot after
// a rewrite.
func TestWriteURIShardsPrunesUnoccupied(t *testing.T) {
	keep := "ipfs://alpha"
	var drop string
	for _, u := range []string{"ipfs://bb", "ipfs://cc", "ipfs://dd", "ipfs://ee", "ipfs://ff"} {
		if shardSlot(uriShardDomain, u, uriShardBits) != shardSlot(uriShardDomain, keep, uriShardBits) {
			drop = u
			break
		}
	}
	if drop == "" {
		t.Fatal("no candidate url lands in a different slot")
	}

	dir := filepath.Join(t.TempDir(), "trie")
	both := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: uriValue(keep)},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: uriValue(drop)},
	}
	if _, err := WriteURIShards(dir, both, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	dropSlot := shardSlot(uriShardDomain, drop, uriShardBits)
	dropPath := filepath.Join(UriShardsDir(dir), shardFileName(uriShardBits, dropSlot))
	if _, err := os.Stat(dropPath); err != nil {
		t.Fatalf("drop slot file missing before prune: %v", err)
	}

	only := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: uriValue(keep)},
	}
	if _, err := WriteURIShards(dir, only, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dropPath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("pruned slot file stat = %v, want not-exist", err)
	}
	if got, err := LookupURI(dir, drop); err != nil || len(got) != 0 {
		t.Errorf("LookupURI(pruned url) = (%+v, %v), want no pointers", got, err)
	}
	if got, err := LookupURI(dir, keep); err != nil || len(got) != 1 {
		t.Errorf("LookupURI(kept url) = (%+v, %v), want one pointer", got, err)
	}
}

// TestWriteURIShardsSkipUnchanged pins the skip contract: an unchanged slot
// keeps the file on disk, a missing one is rewritten, and a changed row in an
// occupied slot rewrites it -- repairing tampering only when its content
// actually changes, never by an unchanged rewrite.
func TestWriteURIShardsSkipUnchanged(t *testing.T) {
	urlA, urlB := "ipfs://alpha", "ipfs://beta"
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: uriValue(urlA)},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: uriValue(urlB)},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteURIShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}

	slotA := shardSlot(uriShardDomain, urlA, uriShardBits)
	slotB := shardSlot(uriShardDomain, urlB, uriShardBits)
	pathA := filepath.Join(UriShardsDir(dir), shardFileName(uriShardBits, slotA))
	pathB := filepath.Join(UriShardsDir(dir), shardFileName(uriShardBits, slotB))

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
	if _, err := WriteURIShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupURI(dir, urlA); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("tampered slot after unchanged rewrite: err = %v, want hash mismatch", err)
	}

	// Delete slot B's file and rewrite identical coverage: the missing file is
	// rewritten even though its recorded sha256 still matches.
	if err := os.Remove(pathB); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteURIShards(dir, events, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	if got, err := LookupURI(dir, urlB); err != nil || len(got) != 1 {
		t.Errorf("LookupURI after restoring missing slot = (%+v, %v), want one pointer", got, err)
	}

	// Change a row inside the tampered slot -- same url, different claim id --
	// so its sha256 changes: the rewrite replaces the file and repairs it.
	changed := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c9", Value: uriValue(urlA)},
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: uriValue(urlB)},
	}
	if _, err := WriteURIShards(dir, changed, 10, 2, "tip-a"); err != nil {
		t.Fatal(err)
	}
	got, err := LookupURI(dir, urlA)
	if err != nil || len(got) != 1 || got[0].ClaimID != "c9" {
		t.Errorf("LookupURI(changed row) = (%+v, %v), want the c9 pointer", got, err)
	}
}

// TestLookupURI pins the reader contract beyond the round trip: a tampered slot
// file is never trusted and a missing manifest fails the lookup loudly.
func TestLookupURI(t *testing.T) {
	urlA := "ipfs://alpha"
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: uriValue(urlA)},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteURIShards(dir, events, 10, 1, "tip-a"); err != nil {
		t.Fatal(err)
	}

	slot := shardSlot(uriShardDomain, urlA, uriShardBits)
	path := filepath.Join(UriShardsDir(dir), shardFileName(uriShardBits, slot))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-2] ^= 0xFF
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupURI(dir, urlA); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("tampered slot: err = %v, want hash mismatch", err)
	}

	// A manifest whose layout disagrees with the writer's must fail loudly;
	// trusting its bits would resolve keys into a different slot and miss
	// silently.
	md, err := os.ReadFile(UriShardsManifestPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var m ShardManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatal(err)
	}
	m.Bits = uriShardBits + 1
	tampered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(UriShardsManifestPath(dir), tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupURI(dir, urlA); err == nil {
		t.Error("tampered bits: want an error, got a silent miss")
	}

	if err := os.Remove(UriShardsManifestPath(dir)); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupURI(dir, urlA); err == nil {
		t.Error("missing manifest: want an error")
	}
}

// TestUriShardsBound pins the binding check the daemon reconciles against:
// bound only to the exact checkpoint triple, and false for a missing view.
func TestUriShardsBound(t *testing.T) {
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: uriValue("ipfs://alpha")},
	}
	dir := filepath.Join(t.TempDir(), "trie")
	if _, err := WriteURIShards(dir, events, 10, 3, "tip-a"); err != nil {
		t.Fatal(err)
	}

	if !UriShardsBound(dir, 10, 3, "tip-a") {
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
		if UriShardsBound(dir, tc.height, tc.trieHeight, tc.tip) {
			t.Errorf("bound at (%d, %d, %s), want false", tc.height, tc.trieHeight, tc.tip)
		}
	}
	missing := filepath.Join(t.TempDir(), "trie")
	if UriShardsBound(missing, 10, 3, "tip-a") {
		t.Error("missing view reports bound")
	}
}
