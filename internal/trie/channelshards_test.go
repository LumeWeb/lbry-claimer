package trie

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec"
	"github.com/golang/protobuf/proto"
	pb "github.com/lbryio/types/v2/go"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

// fakeChannel builds a distinct 20-byte channel claim ID from n: byte i of the
// id is i+n, so candidates enumerate deterministically and display order differs
// from internal order (a representation drift cannot hide behind a palindrome).
func fakeChannel(n byte) [20]byte {
	var id [20]byte
	for i := range id {
		id[i] = byte(i + int(n))
	}
	return id
}

// testPubKeyInfo mirrors the PKIX shape claim.CertificatePublicKey unmarshals:
// an algorithm identifier over secp256k1 and the key point as a bit string.
type testPubKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// pkixDER wraps an uncompressed secp256k1 point the way channel certificates
// carry it: an id-ecPublicKey algorithm identifier whose parameters name curve
// OID 1.3.132.0.10, then the 65-byte point.
func pkixDER(t *testing.T, point []byte) []byte {
	t.Helper()
	var params asn1.RawValue
	// DER of OID 1.3.132.0.10 (secp256k1), the curve certificate keys live on.
	if _, err := asn1.Unmarshal([]byte{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a}, &params); err != nil {
		t.Fatalf("unmarshal secp256k1 OID: %v", err)
	}
	der, err := asn1.Marshal(testPubKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}, // id-ecPublicKey
			Parameters: params,
		},
		PublicKey: asn1.BitString{Bytes: point},
	})
	if err != nil {
		t.Fatalf("marshal public key info: %v", err)
	}
	return der
}

// channelPair is one synthetic signing channel: a freshly generated secp256k1
// key carried as a certificate value, the 36-byte outpoint material its items
// sign over, and the display id rows are keyed under. Real events carry distinct
// outpoints per publishing transaction; tests reuse one pair's material so every
// item under the channel verifies against identical inputs. The key shape and
// digest order mirror what internal/claim's vector tests pin against real chain
// data; here keys are generated so many distinct channels can be exercised.
type channelPair struct {
	priv        *btcec.PrivateKey
	chid        [20]byte
	key         string // display-order hex of chid, the row key
	certValue   []byte // unsigned-envelope certificate carrying the public key point
	outpoint    []byte // 36-byte signing outpoint material
	outpointHex string
}

// newChannelPair generates a channel whose claim ID follows fakeChannel's pattern,
// so slot-distribution scans against fakeChannel stay meaningful.
func newChannelPair(t *testing.T, n byte) channelPair {
	t.Helper()
	chid := fakeChannel(n)
	priv, err := btcec.NewPrivateKey(btcec.S256())
	if err != nil {
		t.Fatalf("channel %d: generate key: %v", n, err)
	}
	certBody, err := proto.Marshal(&pb.Claim{Type: &pb.Claim_Channel{Channel: &pb.Channel{PublicKey: pkixDER(t, priv.PubKey().SerializeUncompressed())}}})
	if err != nil {
		t.Fatalf("channel %d: marshal certificate: %v", n, err)
	}
	var outpoint [36]byte
	outpoint[0] = 0xaa // non-zero prev-hash lead; vout zero in little-endian
	return channelPair{
		priv:        priv,
		chid:        chid,
		key:         chain.DisplayID(chid[:]),
		certValue:   append([]byte{0x00}, certBody...), // unsigned envelope marker
		outpoint:    outpoint[:],
		outpointHex: hex.EncodeToString(outpoint[:]),
	}
}

// serializeRaw lays a signature out the way chain values carry it: R and S as
// fixed 32-byte big-endian halves. btcec's own Serialize emits DER, which the
// signed envelope does not use.
func serializeRaw(sig *btcec.Signature) []byte {
	out := make([]byte, 64)
	rb := sig.R.Bytes()
	copy(out[32-len(rb):32], rb)
	sb := sig.S.Bytes()
	copy(out[64-len(sb):64], sb)
	return out
}

// sign lays a metadata body out the way the chain carries a channel-signed value
// -- version byte 0x01, the 20-byte channel claim ID, then the signature over
// outpoint‖chid‖body -- followed by the body itself. btcec signs the digest
// directly, matching what claim.VerifySignedValue checks with.
func (p channelPair) sign(t *testing.T, title string) []byte {
	t.Helper()
	body := v2Value(title)[1:] // strip the unsigned envelope marker
	digestInput := make([]byte, 0, len(p.outpoint)+len(p.chid)+len(body))
	digestInput = append(digestInput, p.outpoint...)
	digestInput = append(digestInput, p.chid[:]...)
	digestInput = append(digestInput, body...)
	digest := sha256.Sum256(digestInput)
	sig, err := p.priv.Sign(digest[:])
	if err != nil {
		t.Fatalf("sign %q: %v", title, err)
	}
	out := []byte{0x01} // signed envelope marker
	out = append(out, p.chid[:]...)
	out = append(out, serializeRaw(sig)...)
	return append(out, body...)
}

// certEvent is the certificate claim event a pair's items verify against. The
// certificate itself carries no channel linkage and produces no row.
func (p channelPair) certEvent(height int64) chain.Event {
	return chain.Event{Height: height, Op: opClaimName, Name: "channel-" + p.key[:8], ClaimID: p.key, Value: p.certValue}
}

// otherChannelPair returns a pair whose channel claim ID lands in a different
// slot than keyA's, scanning fakeChannel candidates deterministically.
func otherChannelPair(t *testing.T, keyA string) channelPair {
	t.Helper()
	for n := byte(2); n < 40; n++ {
		cand := fakeChannel(n)
		if shardSlot(channelShardDomain, chain.DisplayID(cand[:]), channelShardBits) !=
			shardSlot(channelShardDomain, keyA, channelShardBits) {
			return newChannelPair(t, n)
		}
	}
	t.Fatal("no candidate channel lands in a different slot")
	return channelPair{}
}

func TestWriteChannelShardsRoundTrip(t *testing.T) {
	pairA := newChannelPair(t, 1)
	pairB := newChannelPair(t, 2)
	keyA := pairA.key
	keyB := pairB.key
	events := []chain.Event{
		pairA.certEvent(0),
		// alpha signs under channel A, then updates: the update re-signs with the
		// same channel claim ID and folds to the newest height.
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: pairA.sign(t, "First"), SignOutpoint: pairA.outpointHex},
		{Height: 2, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1", Value: pairA.sign(t, "Second"), SignOutpoint: pairA.outpointHex},
		// beta signs under channel B.
		pairB.certEvent(0),
		{Height: 3, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: pairB.sign(t, "Beta"), SignOutpoint: pairB.outpointHex},
		// A support carries no linkage of its own, even signed and verified: skipped.
		{Height: 4, Op: "support_claim", Name: "alpha", ClaimID: "c1", Value: pairA.sign(t, "Support"), SignOutpoint: pairA.outpointHex},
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
	// derivation would. The key map accumulates the way the daemon's does: this
	// range's certificates join before its rows are built.
	pairA := newChannelPair(t, 1)
	keyA := pairA.key
	first := []chain.Event{
		pairA.certEvent(0),
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: pairA.sign(t, "One"), SignOutpoint: pairA.outpointHex},
	}
	second := []chain.Event{
		{Height: 2, Op: opUpdateClaim, Name: "alpha", ClaimID: "c1", Value: pairA.sign(t, "Two"), SignOutpoint: pairA.outpointHex},
		// A support and a malformed value declare no linkage: both skipped.
		{Height: 3, Op: "support_claim", Name: "gamma", ClaimID: "c3", Value: pairA.sign(t, "Support"), SignOutpoint: pairA.outpointHex},
		{Height: 4, Op: opClaimName, Name: "delta", ClaimID: "c4", Value: []byte{0xFF, 0xFF, 0xFF}},
	}

	dirSplit := filepath.Join(t.TempDir(), "trie-split")
	split := NewChannelShardSet()
	keys := ChannelKeysFrom(first)
	for k, v := range ChannelKeysFrom(second) {
		keys[k] = append(keys[k], v...)
	}
	rows1, _ := ChannelRowsFrom(first, keys)
	split.Add(rows1)
	rows2, _ := ChannelRowsFrom(second, keys)
	split.Add(rows2)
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
	pairA := newChannelPair(t, 1)
	dir := filepath.Join(t.TempDir(), "trie-seq")
	set := NewChannelShardSet()
	batch1 := []chain.Event{
		pairA.certEvent(0),
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: pairA.sign(t, "One"), SignOutpoint: pairA.outpointHex},
	}
	keys := ChannelKeysFrom(batch1)
	rows1, _ := ChannelRowsFrom(batch1, keys)
	set.Add(rows1)
	if _, err := set.Write(dir, 5, 1, "tip-1"); err != nil {
		t.Fatal(err)
	}
	batch2 := []chain.Event{
		{Height: 6, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: pairA.sign(t, "Two"), SignOutpoint: pairA.outpointHex},
	}
	rows2, _ := ChannelRowsFrom(batch2, keys)
	set.Add(rows2)
	m, err := set.Write(dir, 6, 2, "tip-2")
	if err != nil {
		t.Fatal(err)
	}
	// One channel under two items: both pointers share one slot.
	if m.Count != 2 {
		t.Errorf("manifest count = %d, want 2 (one channel, two items)", m.Count)
	}
	got, err := LookupChannel(dir, pairA.key)
	if err != nil || len(got) != 2 {
		t.Errorf("LookupChannel after grow = (%+v, %v), want two pointers", got, err)
	}
}

func TestWriteChannelShardsPrunesUnoccupied(t *testing.T) {
	// Channel keys hash independently, so the drop candidate must land in a
	// different slot than the keep channel.
	pairA := newChannelPair(t, 1)
	keyA := pairA.key
	pairB := otherChannelPair(t, keyA)
	keyB := pairB.key

	dir := filepath.Join(t.TempDir(), "trie")
	both := []chain.Event{
		pairA.certEvent(0),
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: pairA.sign(t, "Alpha"), SignOutpoint: pairA.outpointHex},
		pairB.certEvent(0),
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: pairB.sign(t, "Beta"), SignOutpoint: pairB.outpointHex},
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
		pairA.certEvent(0),
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: pairA.sign(t, "Alpha"), SignOutpoint: pairA.outpointHex},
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
	pairA := newChannelPair(t, 1)
	keyA := pairA.key
	pairB := otherChannelPair(t, keyA)
	keyB := pairB.key

	events := []chain.Event{
		pairA.certEvent(0),
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: pairA.sign(t, "Alpha"), SignOutpoint: pairA.outpointHex},
		pairB.certEvent(0),
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: pairB.sign(t, "Beta"), SignOutpoint: pairB.outpointHex},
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
		pairA.certEvent(0),
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c9", Value: pairA.sign(t, "Alpha"), SignOutpoint: pairA.outpointHex},
		pairB.certEvent(0),
		{Height: 2, Op: opClaimName, Name: "beta", ClaimID: "c2", Value: pairB.sign(t, "Beta"), SignOutpoint: pairB.outpointHex},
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
	pairA := newChannelPair(t, 1)
	keyA := pairA.key
	events := []chain.Event{
		pairA.certEvent(0),
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: pairA.sign(t, "Reader"), SignOutpoint: pairA.outpointHex},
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
	pairA := newChannelPair(t, 1)
	events := []chain.Event{
		pairA.certEvent(0),
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: pairA.sign(t, "Bound"), SignOutpoint: pairA.outpointHex},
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

// TestChannelRowsFromVerifiedOnly pins the verification gate and its counters: a
// row exists only for an event whose signature checks out against the gathered
// certificate key, and every exclusion is counted, never silent.
func TestChannelRowsFromVerifiedOnly(t *testing.T) {
	pairA := newChannelPair(t, 1)
	pairB := newChannelPair(t, 2) // certified nowhere in this batch: unknown key
	var wrong [36]byte
	wrong[0] = 0xbb // valid length, different material: the signature must fail
	events := []chain.Event{
		pairA.certEvent(0),
		{Height: 1, Op: opClaimName, Name: "good", ClaimID: "c1", Value: pairA.sign(t, "Good"), SignOutpoint: pairA.outpointHex},
		{Height: 2, Op: opClaimName, Name: "orphan", ClaimID: "c2", Value: pairB.sign(t, "Orphan"), SignOutpoint: pairB.outpointHex},
		{Height: 3, Op: opClaimName, Name: "nooutpoint", ClaimID: "c3", Value: pairA.sign(t, "No Outpoint")},
		{Height: 4, Op: opClaimName, Name: "wrongmaterial", ClaimID: "c4", Value: pairA.sign(t, "Wrong"), SignOutpoint: hex.EncodeToString(wrong[:])},
	}

	keys := ChannelKeysFrom(events)
	if len(keys) != 1 || keys[pairA.key] == nil {
		t.Fatalf("ChannelKeysFrom = %v, want only the one certificate key", keys)
	}
	rows, st := ChannelRowsFrom(events, keys)
	if st.Signed != 4 || st.Verified != 1 || st.Failed != 1 || st.UnknownKey != 1 || st.BadOutpoint != 1 {
		t.Errorf("stats = %+v, want signed 4, verified 1, failed 1, unknown 1, bad-outpoint 1", st)
	}
	if len(rows) != 1 || rows[0].Name != "good" {
		t.Errorf("rows = %+v, want only the verified item", rows)
	}

	// Without gathered keys nothing verifies: every signed item counts unknown.
	rows, st = ChannelRowsFrom(events, nil)
	if len(rows) != 0 || st.Signed != 4 || st.UnknownKey != 4 {
		t.Errorf("no-key batch: rows = %+v, stats = %+v, want none and four unknown", rows, st)
	}
}

// TestChannelRowsRotationDeterminism pins that a channel updating its
// certificate to a second key yields identical rows whether built in
// range-sized batches during a live scan or rebuilt from the whole coverage.
// Items signed with the first key must survive a rebuild; an item signed with
// a key published only later stays out on both paths, the way processing-time
// verification would have excluded it.
func TestChannelRowsRotationDeterminism(t *testing.T) {
	pair := newChannelPair(t, 9)
	priv2, err := btcec.NewPrivateKey(btcec.S256())
	if err != nil {
		t.Fatalf("generate rotated key: %v", err)
	}
	certBody2, err := proto.Marshal(&pb.Claim{Type: &pb.Claim_Channel{Channel: &pb.Channel{PublicKey: pkixDER(t, priv2.PubKey().SerializeUncompressed())}}})
	if err != nil {
		t.Fatalf("marshal rotated certificate: %v", err)
	}
	rotated := pair
	rotated.priv = priv2
	rotated.certValue = append([]byte{0x00}, certBody2...)

	events := []chain.Event{
		pair.certEvent(1), // the channel publishes its first key
		{Height: 2, Op: opUpdateClaim, Name: "first", ClaimID: "c1", Value: pair.sign(t, "First"), SignOutpoint: pair.outpointHex},
		{Height: 2, Op: opUpdateClaim, Name: "early", ClaimID: "c3", Value: rotated.sign(t, "Early"), SignOutpoint: pair.outpointHex},
		rotated.certEvent(3), // the channel updates to its second key, same claim id
		{Height: 4, Op: opUpdateClaim, Name: "second", ClaimID: "c2", Value: rotated.sign(t, "Second"), SignOutpoint: pair.outpointHex},
	}
	want := map[string]int64{"c1": 2, "c2": 4}

	rowsByClaim := func(rows []ChannelPointer) map[string]int64 {
		out := make(map[string]int64, len(rows))
		for _, r := range rows {
			out[r.ClaimID] = r.Height
		}
		return out
	}
	check := func(path string, rows []ChannelPointer) {
		got := rowsByClaim(rows)
		for id, h := range want {
			if got[id] != h {
				t.Errorf("%s: row %s height = %d, want %d", path, id, got[id], h)
			}
		}
		for id := range got {
			if _, ok := want[id]; !ok {
				t.Errorf("%s: unexpected row %s", path, id)
			}
		}
	}

	// Rebuild path: one pass over the whole coverage.
	rebuildRows, _ := ChannelRowsFrom(events, ChannelKeysFrom(events))
	check("rebuild", rebuildRows)

	// Incremental path: batches arrive range by range; keys accumulate with the
	// daemon's merge rule and each batch's rows join the union.
	var incremental []ChannelPointer
	keys := map[string][]ChannelKey{}
	for _, batch := range [][]chain.Event{events[0:3], events[3:5]} {
		for k, v := range ChannelKeysFrom(batch) {
			keys[k] = append(keys[k], v...)
		}
		rows, _ := ChannelRowsFrom(batch, keys)
		incremental = append(incremental, rows...)
	}
	check("incremental", incremental)
}

// TestChannelKeysDedupedByPoint pins that republishing the same key keeps one
// entry at the earliest height, while a genuinely new key is retained. A later
// duplicate of a point adds no eligibility: an item eligible for it is also
// eligible for the earlier publication, and verification outcome depends only on
// the point.
func TestChannelKeysDedupedByPoint(t *testing.T) {
	pair := newChannelPair(t, 11)
	priv2, err := btcec.NewPrivateKey(btcec.S256())
	if err != nil {
		t.Fatalf("generate second key: %v", err)
	}
	certBody2, err := proto.Marshal(&pb.Claim{Type: &pb.Claim_Channel{Channel: &pb.Channel{PublicKey: pkixDER(t, priv2.PubKey().SerializeUncompressed())}}})
	if err != nil {
		t.Fatalf("marshal second certificate: %v", err)
	}
	rotated := pair
	rotated.priv = priv2
	rotated.certValue = append([]byte{0x00}, certBody2...)

	events := []chain.Event{
		pair.certEvent(1),    // first publication of key A
		pair.certEvent(4),    // the same key republished later
		rotated.certEvent(2), // distinct key B, published between them
	}
	keys := ChannelKeysFrom(events)
	ks := keys[pair.key]
	if len(ks) != 2 {
		t.Fatalf("keys = %+v, want two entries: key A and key B", ks)
	}
	wantA := pair.priv.PubKey().SerializeUncompressed()
	wantB := priv2.PubKey().SerializeUncompressed()
	var hA, hB int64 = -1, -1
	for _, k := range ks {
		switch {
		case bytes.Equal(k.Point, wantA):
			hA = k.Height
		case bytes.Equal(k.Point, wantB):
			hB = k.Height
		}
	}
	if hA != 1 || hB != 2 {
		t.Errorf("heights: A = %d, B = %d, want 1 and 2", hA, hB)
	}

	// The daemon merge keeps the same rule: folding a batch that republishes a
	// retained point adds nothing.
	merged := map[string][]ChannelKey{}
	MergeChannelKeys(merged, ChannelKeysFrom(events[:1]))
	MergeChannelKeys(merged, ChannelKeysFrom(events))
	if len(merged[pair.key]) != 2 {
		t.Errorf("merged = %+v, want the same two entries", merged[pair.key])
	}
}
