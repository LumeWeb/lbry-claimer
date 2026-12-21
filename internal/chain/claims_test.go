package chain

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/wire"
)

// TestPackSignOutpoint pins the byte order of the verification material:
// wire-order previous hash, then vout little-endian. The expected bytes are
// assembled by hand so the test does not reuse production packing. The full
// digest order is anchored end-to-end by the claim verification vectors.
func TestPackSignOutpoint(t *testing.T) {
	var h chainhash.Hash
	for i := range h {
		h[i] = byte(i + 1)
	}
	tx := &wire.MsgTx{TxIn: []*wire.TxIn{
		{PreviousOutPoint: wire.OutPoint{Hash: h, Index: 7}},
		{PreviousOutPoint: wire.OutPoint{Index: 99}}, // later inputs must be ignored
	}}
	want := make([]byte, 0, 36)
	want = append(want, h[:]...)
	want = append(want, byte(7), byte(7>>8), byte(7>>16), byte(7>>24))
	if got := packSignOutpoint(tx); got != hex.EncodeToString(want) {
		t.Fatalf("got %s want %s", got, hex.EncodeToString(want))
	}
	if got := packSignOutpoint(&wire.MsgTx{}); got != "" {
		t.Fatalf("inputless tx: got %q want empty", got)
	}
}

// TestExtractBlockSignOutpoints walks the bundled fixture blocks and checks
// every claim_name/update_claim event carries a 36-byte sign outpoint while
// support rows carry none. It fails if no claim events are found, so the
// check cannot pass vacuously.
func TestExtractBlockSignOutpoints(t *testing.T) {
	dir := "../source/testdata/blocks"
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var claims, supports int
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".bin") {
			continue
		}
		height, err := strconv.ParseInt(strings.TrimSuffix(e.Name(), ".bin"), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		info, _, err := ExtractBlock(height, raw, "")
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		for _, ev := range info.Events {
			switch ev.Op {
			case "claim_name", "update_claim":
				claims++
				b, err := hex.DecodeString(ev.SignOutpoint)
				if err != nil || len(b) != 36 {
					t.Fatalf("%s %q: sign outpoint %q is not 36 bytes", e.Name(), ev.Name, ev.SignOutpoint)
				}
				allZero := true
				for _, x := range b[:32] {
					if x != 0 {
						allZero = false
						break
					}
				}
				if allZero {
					t.Fatalf("%s %q: zero previous-hash", e.Name(), ev.Name)
				}
			case "support_claim":
				supports++
				if ev.SignOutpoint != "" {
					t.Fatalf("%s %q: support row carries sign outpoint %q", e.Name(), ev.Name, ev.SignOutpoint)
				}
			}
		}
	}
	if claims == 0 {
		t.Fatal("fixture blocks produced no claim events")
	}
	t.Logf("checked %d claim events and %d support rows across the fixtures", claims, supports)
}
