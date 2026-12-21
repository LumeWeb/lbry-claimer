package chain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/txscript"
	"github.com/lbryio/lbcd/wire"
	"golang.org/x/crypto/ripemd160"
)

// Event is one claim-related output. It is deliberately small: the archive
// store is derived data, and the raw value is re-fetched only when needed.
type Event struct {
	Height       int64  `json:"height"`
	TxID         string `json:"txid"`
	Vout         uint32 `json:"vout"`
	Op           string `json:"op"`
	Name         string `json:"name"`
	ClaimID      string `json:"claim_id"` // display order (reversed internal bytes)
	ValueLen     int    `json:"value_len"`
	ValueSHA256  string `json:"value_sha256"`
	Amount       int64  `json:"amount"`
	Resolved     bool   `json:"resolved,omitempty"`      // spend rows only; false when the outpoint was unknown
	SpendTxID    string `json:"spend_txid,omitempty"`    // spender transaction for spend rows
	SpendVin     uint32 `json:"spend_vin,omitempty"`     // spender input index for spend rows
	SignOutpoint string `json:"sign_outpoint,omitempty"` // publishing tx first input, wire hash then vout LE; signed-value verification material
	Value        []byte `json:"-"`                       // raw claim value, not persisted in the event row
}

// Spend is one transaction input. The pipeline resolves it against the unspent
// claim-outpoint map; ExtractBlock does not know which outpoints are claims.
type Spend struct {
	PrevOut     wire.OutPoint
	SpenderTxID chainhash.Hash
	SpenderVout uint32
}

// BlockInfo is what the scanner keeps from a block after the raw bytes are
// dropped.
type BlockInfo struct {
	Height        int64
	Hash          string
	PrevHash      string
	MerkleRoot    string
	ClaimTrieRoot string
	Timestamp     int64
	Bits          uint32
	Header        [HeaderSize]byte
	TxCount       int
	Malformed     int
	Events        []Event
	Spends        []Spend
	// ArchiveEvents is the resolved event stream (claims followed by spends).
	// Archive writers use it when set; plain extraction leaves it nil.
	ArchiveEvents []Event `json:"-"`
}

// ExtractBlock parses a raw block, verifies its transaction merkle root, and
// extracts claim outputs. The raw bytes are not retained; the parsed
// transactions come back alongside the info so callers that need them feed
// consumers like the claim trie without re-parsing the block.
func ExtractBlock(height int64, raw []byte, expectHash string) (*BlockInfo, []*wire.MsgTx, error) {
	var block wire.MsgBlock
	if err := block.Deserialize(bytes.NewReader(raw)); err != nil {
		return nil, nil, fmt.Errorf("deserialize block: %w", err)
	}

	if err := VerifyPoW(&block.Header); err != nil {
		return nil, nil, fmt.Errorf("proof of work at %d: %w", height, err)
	}

	blockHash := block.BlockHash().String()
	if expectHash != "" && blockHash != expectHash {
		return nil, nil, fmt.Errorf("block hash mismatch: got %s want %s", blockHash, expectHash)
	}

	txids := txIDs(block.Transactions)
	if root := MerkleRootFromIDs(txids); root != block.Header.MerkleRoot {
		return nil, nil, fmt.Errorf("merkle root mismatch at %d: computed %s header %s",
			height, root.String(), block.Header.MerkleRoot.String())
	}

	var hdr bytes.Buffer
	if err := block.Header.Serialize(&hdr); err != nil {
		return nil, nil, fmt.Errorf("serialize header: %w", err)
	}
	if hdr.Len() != HeaderSize {
		return nil, nil, fmt.Errorf("unexpected header length %d", hdr.Len())
	}

	info := &BlockInfo{
		Height:        height,
		Hash:          blockHash,
		PrevHash:      block.Header.PrevBlock.String(),
		MerkleRoot:    block.Header.MerkleRoot.String(),
		ClaimTrieRoot: block.Header.ClaimTrie.String(),
		Timestamp:     block.Header.Timestamp.Unix(),
		Bits:          block.Header.Bits,
		TxCount:       len(block.Transactions),
	}
	copy(info.Header[:], hdr.Bytes())

	for i, tx := range block.Transactions {
		txid := txids[i]
		for vin, in := range tx.TxIn {
			info.Spends = append(info.Spends, Spend{
				PrevOut:     in.PreviousOutPoint,
				SpenderTxID: txid,
				SpenderVout: uint32(vin),
			})
		}
		for vout, out := range tx.TxOut {
			script := out.PkScript
			if len(script) == 0 || !isClaimOpcode(script[0]) {
				continue
			}
			cs, err := txscript.ExtractClaimScript(script)
			if err != nil {
				info.Malformed++
				continue
			}

			claimID := cs.ClaimID
			if cs.Opcode == txscript.OP_CLAIMNAME {
				id := ClaimIDFromOutpoint(txid, uint32(vout))
				claimID = id[:]
			}

			signOP := ""
			if cs.Opcode == txscript.OP_CLAIMNAME || cs.Opcode == txscript.OP_UPDATECLAIM {
				signOP = packSignOutpoint(tx)
			}

			info.Events = append(info.Events, Event{
				Height:       height,
				TxID:         txid.String(),
				Vout:         uint32(vout),
				Op:           OpName(cs.Opcode),
				Name:         string(cs.Name),
				ClaimID:      DisplayID(claimID),
				ValueLen:     len(cs.Value),
				ValueSHA256:  hashHex(cs.Value),
				Amount:       out.Value,
				SignOutpoint: signOP,
				Value:        append([]byte(nil), cs.Value...),
			})
		}
	}

	return info, block.Transactions, nil
}

// packSignOutpoint packs the publishing transaction's first input outpoint as
// verification material for signed values: wire-order previous hash, then vout
// little-endian. The vout ordering deliberately differs from ClaimIDFromOutpoint,
// which hashes the big-endian vout into the claim id.
func packSignOutpoint(tx *wire.MsgTx) string {
	if len(tx.TxIn) == 0 {
		return ""
	}
	po := tx.TxIn[0].PreviousOutPoint
	var buf [36]byte
	copy(buf[:32], po.Hash[:])
	binary.LittleEndian.PutUint32(buf[32:], po.Index)
	return hex.EncodeToString(buf[:])
}

func isClaimOpcode(op byte) bool {
	return op == txscript.OP_CLAIMNAME ||
		op == txscript.OP_SUPPORTCLAIM ||
		op == txscript.OP_UPDATECLAIM
}

func OpName(op byte) string {
	switch op {
	case txscript.OP_CLAIMNAME:
		return "claim_name"
	case txscript.OP_SUPPORTCLAIM:
		return "support_claim"
	case txscript.OP_UPDATECLAIM:
		return "update_claim"
	default:
		return "unknown"
	}
}

// ClaimIDFromOutpoint implements the OP_CLAIMNAME claim ID:
//
//	RIPEMD160(SHA256(txid-internal-order || vout-big-endian))
func ClaimIDFromOutpoint(txid chainhash.Hash, vout uint32) [20]byte {
	var buf [36]byte
	copy(buf[:32], txid[:])
	binary.BigEndian.PutUint32(buf[32:], vout)
	h := sha256.Sum256(buf[:])
	r := ripemd160.New()
	r.Write(h[:])
	var id [20]byte
	copy(id[:], r.Sum(nil))
	return id
}

// DisplayID reverses internal byte order, matching lbcd's ClaimID.String().
func DisplayID(id []byte) string {
	rev := make([]byte, len(id))
	for i := range id {
		rev[i] = id[len(id)-1-i]
	}
	return hex.EncodeToString(rev)
}

// txIDs hashes every transaction once. Callers that need both the merkle root
// and the per-transaction ids share this, so TxHash is not computed twice.
func txIDs(txs []*wire.MsgTx) []chainhash.Hash {
	ids := make([]chainhash.Hash, len(txs))
	for i, tx := range txs {
		ids[i] = tx.TxHash()
	}
	return ids
}

// MerkleRoot computes the Bitcoin-style transaction merkle root over txids.
// The root is in internal byte order, like chainhash.Hash.String() displays
// reversed.
func MerkleRoot(txs []*wire.MsgTx) chainhash.Hash {
	return MerkleRootFromIDs(txIDs(txs))
}

// MerkleRootFromIDs folds a list of txids down to one root. An odd level
// duplicates its last element, as Bitcoin does. The input is not modified.
func MerkleRootFromIDs(level []chainhash.Hash) chainhash.Hash {
	if len(level) == 0 {
		return chainhash.Hash{}
	}
	for len(level) > 1 {
		next := make([]chainhash.Hash, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			other := i + 1
			if other == len(level) {
				other = i
			}
			var pair [64]byte
			copy(pair[:32], level[i][:])
			copy(pair[32:], level[other][:])
			next = append(next, chainhash.DoubleHashH(pair[:]))
		}
		level = next
	}
	return level[0]
}

func hashHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
