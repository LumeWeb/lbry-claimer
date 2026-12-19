package chain

import (
	"bytes"
	"fmt"

	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/txscript"
	"github.com/lbryio/lbcd/wire"
)

// VerifyMerkleProof recomputes a tx merkle root from an explorer merkle proof.
// pos is the tx position, branch is display-order hex hashes. wantRootHex is
// the header's MerkleRoot in display order.
func VerifyMerkleProof(txid string, pos int, branch []string, wantRootHex string) error {
	cur, err := chainhash.NewHashFromStr(txid)
	if err != nil {
		return fmt.Errorf("parse txid: %w", err)
	}
	acc := *cur
	for _, node := range branch {
		sib, err := chainhash.NewHashFromStr(node)
		if err != nil {
			return fmt.Errorf("parse branch node: %w", err)
		}
		var pair [64]byte
		if pos%2 == 1 {
			copy(pair[:32], sib[:])
			copy(pair[32:], acc[:])
		} else {
			copy(pair[:32], acc[:])
			copy(pair[32:], sib[:])
		}
		acc = chainhash.DoubleHashH(pair[:])
		pos /= 2
	}
	want, err := chainhash.NewHashFromStr(wantRootHex)
	if err != nil {
		return fmt.Errorf("parse root: %w", err)
	}
	if !bytes.Equal(acc[:], want[:]) {
		return fmt.Errorf("merkle root mismatch: computed %s want %s", acc.String(), want.String())
	}
	return nil
}

// HeaderSize is the serialized LBRY block-header size.
const HeaderSize = 112

// ParseHeader decodes a raw LBRY header.
func ParseHeader(raw []byte) (*wire.BlockHeader, error) {
	if len(raw) != HeaderSize {
		return nil, fmt.Errorf("header length %d, want %d", len(raw), HeaderSize)
	}
	var h wire.BlockHeader
	if err := h.Deserialize(bytes.NewReader(raw)); err != nil {
		return nil, fmt.Errorf("deserialize header: %w", err)
	}
	return &h, nil
}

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
	if int(ev.Vout) >= len(tx.TxOut) {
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
