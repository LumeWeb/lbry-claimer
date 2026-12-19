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

// Real values from block 2244900, tx 722b652c... (position 0).
func TestVerifyMerkleProofRealVector(t *testing.T) {
	txid := "722b652c3404e554c5dad34db6c008204890f7906fc1de0fc1ff3aa2ae0ce5ac"
	branch := []string{
		"5ad611795b89e416a140daaabfc87de85b3cb3c12574bd6f3f273e2443de6f75",
		"4ecca382d4fc22db736fa44a0fc91d98bb34532ad566c4640852162b5ea7cd33",
		"2e2e93f75b37d1862b402abadc49b8e3810c587a386316c1a48896f54c080248",
		"94deeb9c2220131b55ff385dda3ad0f200f6c337cbb97a4a36ff99702c53eaaf",
		"f7d5028ab7aab4768c725be91c1f373953b4c16274f6ef917dc1fc29718509a3",
		"abb9a453e34f9f95f7eb2e90ae00a16a6c582b952e556f5c215e34b3af3a8899",
	}
	root := "5b0f68584baf8989b36b9b61123eff97c82801d5689a4ab92be575cb238b0f3f"
	if err := VerifyMerkleProof(txid, 0, branch, root); err != nil {
		t.Fatal(err)
	}
	if err := VerifyMerkleProof(txid, 0, branch, "00"+root[2:]); err == nil {
		t.Fatal("expected mismatch")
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
