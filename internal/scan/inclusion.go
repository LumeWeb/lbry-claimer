package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/wire"
	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
	lbrychain "go.lumeweb.com/liblbry/chain"
)

// BlockTxIDs lists the transaction IDs of one block, in block order and
// including the coinbase. One record exists per block that carries claim
// events; a block without events gets none.
//
// The list is a verification artifact, not a transaction index: nothing looks
// transactions up by ID across ranges. Verify recomputes the block's merkle
// root from it and compares that root to the header, then checks that every
// event at that height has its transaction among the IDs.
type BlockTxIDs struct {
	Height int64    `json:"height"`
	TxIDs  []string `json:"txids"`
}

// buildBlockTxIDs returns the transaction-ID record for one block, or nil when
// the block carries no events. Every event transaction must be present in the
// block; a missing one is a scan bug and stops the range.
func buildBlockTxIDs(height int64, raw []byte, events []chain.Event) (*BlockTxIDs, error) {
	if len(events) == 0 {
		return nil, nil
	}
	var block wire.MsgBlock
	if err := block.Deserialize(bytes.NewReader(raw)); err != nil {
		return nil, fmt.Errorf("height %d: deserialize block for tx ids: %w", height, err)
	}
	ids := make([]string, len(block.Transactions))
	inBlock := make(map[string]struct{}, len(block.Transactions))
	for i, tx := range block.Transactions {
		ids[i] = tx.TxHash().String()
		inBlock[ids[i]] = struct{}{}
	}
	for _, ev := range events {
		txid := ev.TxID
		if ev.Op == claim.OpClaimSpend {
			txid = ev.SpendTxID
		}
		if txid == "" {
			return nil, fmt.Errorf("height %d: event has no transaction id", height)
		}
		if _, ok := inBlock[txid]; !ok {
			return nil, fmt.Errorf("height %d: transaction %s not found in block", height, txid)
		}
	}
	return &BlockTxIDs{Height: height, TxIDs: ids}, nil
}

// verifyBlockTxIDs reads the tx-id file and checks every record against its
// header: the height must fall inside the range, heights must increase, and
// the recorded IDs must recompute to the header's merkle root. It returns the
// root over the exact lines and the records keyed by height.
func verifyBlockTxIDs(path string, headers map[int64]HeaderRecord, from, to int64) (string, map[int64]BlockTxIDs, error) {
	h := sha256.New()
	h.Write([]byte(txidDomain))
	out := make(map[int64]BlockTxIDs)
	first := true
	var last int64
	err := forEachLine(path, func(line []byte) error {
		var rec BlockTxIDs
		if err := json.Unmarshal(line, &rec); err != nil {
			return fmt.Errorf("tx id line %d: %w", len(out), err)
		}
		if rec.Height < from || rec.Height > to {
			return fmt.Errorf("tx id line %d: height %d outside %d..%d", len(out), rec.Height, from, to)
		}
		if !first && rec.Height <= last {
			return fmt.Errorf("tx id line %d: height %d does not follow %d", len(out), rec.Height, last)
		}
		hdr, ok := headers[rec.Height]
		if !ok {
			return fmt.Errorf("tx ids at height %d: no header in range", rec.Height)
		}
		ids := make([]chainhash.Hash, 0, len(rec.TxIDs))
		for _, s := range rec.TxIDs {
			id, err := chainhash.NewHashFromStr(s)
			if err != nil {
				return fmt.Errorf("tx ids at height %d: %w", rec.Height, err)
			}
			ids = append(ids, *id)
		}
		if len(ids) == 0 {
			return fmt.Errorf("tx ids at height %d: empty list", rec.Height)
		}
		if got := lbrychain.MerkleRootFromIDs(ids).String(); got != hdr.MerkleRoot {
			return fmt.Errorf("height %d: merkle root from tx ids %s, header says %s", rec.Height, got, hdr.MerkleRoot)
		}
		h.Write(line)
		h.Write([]byte{'\n'})
		out[rec.Height] = rec
		last = rec.Height
		first = false
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), out, nil
}

// verifyEventInclusion checks that every event's transaction is among the IDs
// recorded for its block. A resolved spend must also agree with the claim
// event for the outpoint it spends. Event content is not re-derived here: the
// amount, value digest, and script fields are committed by the event root but
// taken from the extractor, and re-checking them against raw transactions is
// an audit, not a verification step.
func verifyEventInclusion(events []chain.Event, blocks map[int64]BlockTxIDs) error {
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
	// Build each block's ID set once and reuse it across the events at that
	// height; scanning the list per event would be O(events x txs) per block.
	sets := make(map[int64]map[string]struct{})
	for i, ev := range events {
		rec, ok := blocks[ev.Height]
		if !ok {
			return fmt.Errorf("event %d: no transaction ids recorded for height %d", i, ev.Height)
		}
		set, ok := sets[ev.Height]
		if !ok {
			set = make(map[string]struct{}, len(rec.TxIDs))
			for _, id := range rec.TxIDs {
				set[id] = struct{}{}
			}
			sets[ev.Height] = set
		}
		txid := ev.TxID
		if ev.Op == claim.OpClaimSpend {
			txid = ev.SpendTxID
		}
		if _, ok := set[txid]; !ok {
			return fmt.Errorf("event %d: transaction %s is not in block %d", i, txid, ev.Height)
		}
		if ev.Op == claim.OpClaimSpend && ev.Resolved {
			claimEv, ok := claims[outpoint{txid: ev.TxID, vout: ev.Vout}]
			if ok && claimEv.ClaimID != ev.ClaimID {
				return fmt.Errorf("event %d: spent claim id %s, claim event says %s", i, ev.ClaimID, claimEv.ClaimID)
			}
		}
	}
	return nil
}
