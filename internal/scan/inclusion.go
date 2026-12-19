package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/txscript"
	"github.com/lbryio/lbcd/wire"
	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
)

// TxProof proves one transaction is in one block and carries the raw bytes
// needed to re-check the event against the transaction.
type TxProof struct {
	Height int64    `json:"height"`
	TxID   string   `json:"txid"`
	Pos    int      `json:"pos"`
	Branch []string `json:"branch"`
	Raw    string   `json:"raw"` // serialized transaction, hex
}

func proofKey(height int64, txid string) string {
	return fmt.Sprintf("%d/%s", height, txid)
}

func buildProofs(height int64, raw []byte, events []chain.Event) ([]TxProof, error) {
	var block wire.MsgBlock
	if err := block.Deserialize(bytes.NewReader(raw)); err != nil {
		return nil, fmt.Errorf("height %d: deserialize block for proofs: %w", height, err)
	}
	positions := make(map[string]int, len(block.Transactions))
	for i, tx := range block.Transactions {
		positions[tx.TxHash().String()] = i
	}
	needed := make([]string, 0, len(events))
	seen := make(map[string]struct{}, len(events))
	for _, ev := range events {
		txid := ev.TxID
		if ev.Op == claim.OpClaimSpend {
			txid = ev.SpendTxID
		}
		if txid == "" {
			return nil, fmt.Errorf("height %d: event has no transaction id", height)
		}
		if _, ok := seen[txid]; ok {
			continue
		}
		seen[txid] = struct{}{}
		needed = append(needed, txid)
	}
	proofs := make([]TxProof, 0, len(needed))
	for _, txid := range needed {
		pos, ok := positions[txid]
		if !ok {
			return nil, fmt.Errorf("height %d: transaction %s not found in block", height, txid)
		}
		var buf bytes.Buffer
		if err := block.Transactions[pos].Serialize(&buf); err != nil {
			return nil, fmt.Errorf("height %d: serialize %s: %w", height, txid, err)
		}
		proofs = append(proofs, TxProof{
			Height: height,
			TxID:   txid,
			Pos:    pos,
			Branch: merkleBranch(block.Transactions, pos),
			Raw:    hex.EncodeToString(buf.Bytes()),
		})
	}
	return proofs, nil
}

func merkleBranch(txs []*wire.MsgTx, index int) []string {
	if index < 0 || index >= len(txs) {
		return nil
	}
	level := make([]chainhash.Hash, len(txs))
	for i, tx := range txs {
		level[i] = tx.TxHash()
	}
	pos := index
	var branch []string
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		sibling := pos ^ 1
		branch = append(branch, level[sibling].String())
		next := make([]chainhash.Hash, 0, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			var pair [64]byte
			copy(pair[:32], level[i][:])
			copy(pair[32:], level[i+1][:])
			next = append(next, chainhash.DoubleHashH(pair[:]))
		}
		level = next
		pos /= 2
	}
	return branch
}

func verifyTxProofs(path string, headers map[int64]HeaderRecord, wantCount int) (map[string]TxProof, error) {
	out := make(map[string]TxProof)
	err := forEachLine(path, func(line []byte) error {
		var p TxProof
		if err := json.Unmarshal(line, &p); err != nil {
			return fmt.Errorf("proof line %d: %w", len(out), err)
		}
		raw, err := hex.DecodeString(p.Raw)
		if err != nil {
			return fmt.Errorf("proof %s: decode raw tx: %w", p.TxID, err)
		}
		var tx wire.MsgTx
		if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
			return fmt.Errorf("proof %s: deserialize raw tx: %w", p.TxID, err)
		}
		if got := tx.TxHash().String(); got != p.TxID {
			return fmt.Errorf("proof %s: raw tx hash %s", p.TxID, got)
		}
		hdr, ok := headers[p.Height]
		if !ok {
			return fmt.Errorf("proof %s: no header at height %d", p.TxID, p.Height)
		}
		if err := chain.VerifyMerkleProof(p.TxID, p.Pos, p.Branch, hdr.MerkleRoot); err != nil {
			return fmt.Errorf("proof %s at %d: %w", p.TxID, p.Height, err)
		}
		key := proofKey(p.Height, p.TxID)
		if _, ok := out[key]; ok {
			return fmt.Errorf("proof %s at %d: duplicate", p.TxID, p.Height)
		}
		out[key] = p
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) != wantCount {
		return nil, fmt.Errorf("proof count %d, manifest says %d", len(out), wantCount)
	}
	return out, nil
}

func verifyEventProofs(events []chain.Event, proofs map[string]TxProof) error {
	type outpoint struct {
		txid string
		vout uint32
	}
	claims := make(map[outpoint]chain.Event)
	for _, ev := range events {
		if ev.Op != claim.OpClaimSpend {
			claims[outpoint{txid: ev.TxID, vout: ev.Vout}] = ev
		}
	}
	for i, ev := range events {
		if ev.Op == claim.OpClaimSpend {
			p, ok := proofs[proofKey(ev.Height, ev.SpendTxID)]
			if !ok {
				return fmt.Errorf("event %d: missing proof for spend tx %s", i, ev.SpendTxID)
			}
			raw, err := hex.DecodeString(p.Raw)
			if err != nil {
				return fmt.Errorf("event %d: decode spend tx: %w", i, err)
			}
			if err := verifySpendInTx(ev, raw); err != nil {
				return fmt.Errorf("event %d: %w", i, err)
			}
			if ev.Resolved {
				claimEv, ok := claims[outpoint{txid: ev.TxID, vout: ev.Vout}]
				if ok && claimEv.ClaimID != ev.ClaimID {
					return fmt.Errorf("event %d: spent claim id %s, claim event says %s", i, ev.ClaimID, claimEv.ClaimID)
				}
			}
			continue
		}
		p, ok := proofs[proofKey(ev.Height, ev.TxID)]
		if !ok {
			return fmt.Errorf("event %d: missing proof for tx %s", i, ev.TxID)
		}
		raw, err := hex.DecodeString(p.Raw)
		if err != nil {
			return fmt.Errorf("event %d: decode claim tx: %w", i, err)
		}
		if err := verifyClaimEvent(ev, raw); err != nil {
			return fmt.Errorf("event %d: %w", i, err)
		}
	}
	return nil
}

func verifyClaimEvent(ev chain.Event, raw []byte) error {
	if err := chain.VerifyEventInTx(ev, raw); err != nil {
		return err
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
		return fmt.Errorf("deserialize claim tx: %w", err)
	}
	out := tx.TxOut[ev.Vout]
	if out.Value != ev.Amount {
		return fmt.Errorf("amount %d, transaction output says %d", ev.Amount, out.Value)
	}
	cs, err := txscript.ExtractClaimScript(out.PkScript)
	if err != nil {
		return fmt.Errorf("extract claim script: %w", err)
	}
	if len(cs.Value) != ev.ValueLen {
		return fmt.Errorf("value length %d, transaction says %d", ev.ValueLen, len(cs.Value))
	}
	sum := sha256.Sum256(cs.Value)
	if got := hex.EncodeToString(sum[:]); got != ev.ValueSHA256 {
		return fmt.Errorf("value hash %s, transaction says %s", ev.ValueSHA256, got)
	}
	return nil
}

func verifySpendInTx(ev chain.Event, raw []byte) error {
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
		return fmt.Errorf("deserialize spend tx: %w", err)
	}
	if got := tx.TxHash().String(); got != ev.SpendTxID {
		return fmt.Errorf("spend txid %s, event says %s", got, ev.SpendTxID)
	}
	if int(ev.SpendVin) >= len(tx.TxIn) {
		return fmt.Errorf("spend input %d out of range (%d)", ev.SpendVin, len(tx.TxIn))
	}
	prev := tx.TxIn[ev.SpendVin].PreviousOutPoint
	if prev.Hash.String() != ev.TxID || prev.Index != ev.Vout {
		return fmt.Errorf("spend input points to %s:%d, event says %s:%d",
			prev.Hash.String(), prev.Index, ev.TxID, ev.Vout)
	}
	return nil
}
