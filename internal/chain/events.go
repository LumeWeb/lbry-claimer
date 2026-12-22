package chain

import (
	"bytes"
	"fmt"

	"github.com/lbryio/lbcd/txscript"
	"github.com/lbryio/lbcd/wire"
)

// VerifyEventInTx checks that the raw transaction really contains the claim
// output described by the event, and that the claim ID matches the script.
func VerifyEventInTx(ev Event, rawTx []byte) error {
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(rawTx)); err != nil {
		return fmt.Errorf("deserialize tx: %w", err)
	}
	if tx.TxHash().String() != ev.TxID {
		return fmt.Errorf("txid mismatch: got %s want %s", tx.TxHash().String(), ev.TxID)
	}
	if ev.Vout >= uint32(len(tx.TxOut)) {
		return fmt.Errorf("vout %d out of range (%d outputs)", ev.Vout, len(tx.TxOut))
	}
	cs, err := txscript.ExtractClaimScript(tx.TxOut[ev.Vout].PkScript)
	if err != nil {
		return fmt.Errorf("extract claim script: %w", err)
	}
	if string(cs.Name) != ev.Name {
		return fmt.Errorf("name mismatch: script %q event %q", cs.Name, ev.Name)
	}
	if OpName(cs.Opcode) != ev.Op {
		return fmt.Errorf("op mismatch: script %s event %s", OpName(cs.Opcode), ev.Op)
	}

	id := cs.ClaimID
	if cs.Opcode == txscript.OP_CLAIMNAME {
		x := ClaimIDFromOutpoint(tx.TxHash(), ev.Vout)
		id = x[:]
	}
	if DisplayID(id) != ev.ClaimID {
		return fmt.Errorf("claim id mismatch: script %s event %s", DisplayID(id), ev.ClaimID)
	}
	return nil
}
