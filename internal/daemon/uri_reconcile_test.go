package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/logging"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/trie"
)

// TestReconcileURIShardsStreamsValues pins the uri reconcile against a coverage
// range whose claim carries a source url: rows derive from raw values, so a
// stream that does not refill values contributes nothing and binds an empty
// view over real coverage. With the flag wrong the lookup finds no row.
func TestReconcileURIShardsStreamsValues(t *testing.T) {
	h := sha256.Sum256(nil)
	_ = h
	raw := uriValueForReconcile("ipfs://reconciled")

	store := t.TempDir()
	rangeDir := filepath.Join(store, scan.RangeDirName(1, 2))
	res := &scan.Result{
		From:    1,
		To:      2,
		Headers: []scan.HeaderRecord{{Height: 1, Hash: "aaaa", Raw: make([]byte, 112)}},
		Events: []chain.Event{{
			Height:      1,
			Op:          "claim_name",
			Name:        "reconciled",
			ClaimID:     "claimid",
			Value:       raw,
			ValueLen:    len(raw),
			ValueSHA256: valueSHA(raw),
		}},
	}
	mf, err := scan.Write(rangeDir, res)
	if err != nil {
		t.Fatal(err)
	}

	cfg := fixtureConfig(t)
	cfg.Store.Dir = store
	lv, err := logging.New(cfg.Logging)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lv.Close() }()

	r := New(cfg, lv.Logger, nil)
	ct, err := trie.Open(trie.Dir(store))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { ct.Close() }()
	r.ct = ct
	r.cp = &trie.Checkpoint{Height: 2, TrieHeight: 0, Hash: "aaaa"}

	ranges := []scan.Range{{From: res.From, To: res.To, Dir: rangeDir, Manifest: mf}}
	if err := r.reconcileURIShards(ranges); err != nil {
		t.Fatalf("reconcile uri shards: %v", err)
	}

	got, err := trie.LookupURI(trie.Dir(store), "ipfs://reconciled")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "reconciled" {
		t.Fatalf("lookup after reconcile = %+v, want one pointer for the reconciled name", got)
	}
}

func valueSHA(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// uriValueForReconcile hand-builds a v2 claim value on the wire: an unsigned
// envelope wrapping one stream source whose url field carries s. Field numbers
// come from the generated types code (Claim.stream 1, Stream.source 1,
// Source.url 5); the same construction the trie uri tests pin with
// TestUriValueCarriesSourceURL. Strings stay under 128 bytes so single-byte
// lengths hold.
func uriValueForReconcile(url string) []byte {
	innerSrc := []byte{0x2a, byte(len(url))}
	innerSrc = append(innerSrc, url...)
	innerStream := []byte{0x0a, byte(len(innerSrc))}
	innerStream = append(innerStream, innerSrc...)
	return append([]byte{0x00, 0x0a, byte(len(innerStream))}, innerStream...)
}
