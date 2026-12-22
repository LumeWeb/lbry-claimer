package chain

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/txscript"
	"github.com/lbryio/lbcd/wire"
)

// claimTx builds a transaction whose only output is an OP_CLAIMNAME script, so
// VerifyEventInTx can be exercised without a chain fixture.
func claimTx(t *testing.T, name, value string, amount int64) ([]byte, chainhash.Hash) {
	t.Helper()
	sb := txscript.NewScriptBuilder()
	sb.AddOp(txscript.OP_CLAIMNAME)
	sb.AddData([]byte(name))
	sb.AddData([]byte(value))
	sb.AddOp(txscript.OP_2DROP)
	sb.AddOp(txscript.OP_DROP)
	script, err := sb.Script()
	if err != nil {
		t.Fatal(err)
	}
	tx := &wire.MsgTx{}
	tx.TxIn = []*wire.TxIn{{PreviousOutPoint: wire.OutPoint{Index: ^uint32(0)}}}
	tx.TxOut = []*wire.TxOut{{Value: amount, PkScript: script}}
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), tx.TxHash()
}

// TestVerifyEventInTxHugeVoutRejected asserts an out-of-range vout is rejected
// rather than indexing past the outputs. The cast-free comparison matters on
// 32-bit builds, where int(ev.Vout) would wrap negative for vouts at or above
// 2^31; on 64-bit builds both shapes reject, so this test documents intent and
// guards the index, not the wrap.
func TestVerifyEventInTxHugeVoutRejected(t *testing.T) {
	raw, txid := claimTx(t, "some-name", "value", 1)
	ev := Event{TxID: txid.String(), Vout: 1 << 31, Name: "some-name", Op: "CLAIMNAME", ClaimID: DisplayID(make([]byte, 20))}
	if err := VerifyEventInTx(ev, raw); err == nil {
		t.Fatal("huge vout accepted")
	}
}

// Cross-checked by an independent Python hashlib implementation against the
// OP_CLAIMNAME output in tx 0531f702... vout 0.
func TestClaimIDFromOutpointKnownVector(t *testing.T) {
	h, err := chainhash.NewHashFromStr("0531f7028ed47ab78b3c04af3b8453ac72191ec5596726ca8f78b778591f0412")
	if err != nil {
		t.Fatal(err)
	}
	got := ClaimIDFromOutpoint(*h, 0)
	if DisplayID(got[:]) != "8071a8b9f649f7cedebbb4dd04546cadfb0bec1a" {
		t.Fatalf("got %s", DisplayID(got[:]))
	}
}

func displayClaimID(txid chainhash.Hash) string {
	id := ClaimIDFromOutpoint(txid, 0)
	return DisplayID(id[:])
}

func TestVerifyEventInTx(t *testing.T) {
	raw, txid := claimTx(t, "channel", "value", 100000000)
	honest := Event{
		TxID:    txid.String(),
		Vout:    0,
		Op:      "claim_name",
		Name:    "channel",
		ClaimID: displayClaimID(txid),
	}
	if err := VerifyEventInTx(honest, raw); err != nil {
		t.Fatalf("honest event rejected: %v", err)
	}

	tests := []struct {
		name string
		mut  func(e *Event)
		want string
	}{
		{"tx id", func(e *Event) { e.TxID = strings.Repeat("0", 64) }, "txid mismatch"},
		{"vout out of range", func(e *Event) { e.Vout = 1 }, "out of range"},
		{"name", func(e *Event) { e.Name = "other" }, "name mismatch"},
		{"op", func(e *Event) { e.Op = "support_claim" }, "op mismatch"},
		{"claim id", func(e *Event) { e.ClaimID = strings.Repeat("0", 40) }, "claim id mismatch"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bad := honest
			tc.mut(&bad)
			err := VerifyEventInTx(bad, raw)
			if err == nil {
				t.Fatal("tampered event accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %q, want it to mention %q", err, tc.want)
			}
		})
	}
}
