// Package trie feeds lbcd's claim trie from the scan stream so the archive can
// say which claim currently wins a name. The trie keeps its own state beside
// the ranges; the daemon commits to it only after a range and its index are
// durable, rebuilds it from verified coverage when the state goes missing, and
// rewinds it with lbcd's ResetHeight when a crash leaves it ahead of the
// resume checkpoint.
//
// The extractor and change dispatch mirror lbcd's own chain converter for
// lbcd v0.22.119, the version this module depends on.
package trie

import (
	"fmt"
	"path/filepath"

	"github.com/lbryio/lbcd/claimtrie"
	"github.com/lbryio/lbcd/claimtrie/change"
	"github.com/lbryio/lbcd/claimtrie/config"
	"github.com/lbryio/lbcd/claimtrie/param"
	"github.com/lbryio/lbcd/txscript"
	"github.com/lbryio/lbcd/wire"
)

// DirName is the directory, relative to the scan output directory, that holds
// the claim trie state and its resume checkpoint. Its name does not parse as a
// range, so the range walk skips it.
const DirName = "trie"

// Dir is where the trie state lives for a scan output directory.
func Dir(out string) string { return filepath.Join(out, DirName) }

// Open creates a claim trie backed by the given data directory. RamTrie keeps
// the merkle trie in memory; the node, temporal, and block repos are on disk.
// lbcd's own config notes that the alternative uses more RAM, more time, and
// 40 GB+ of disk, so RamTrie stays on.
// newClaimTrie is the seam tests replace to exercise unusable state without
// crafting a corrupt repository on disk.
var newClaimTrie = claimtrie.New

// Open creates a claim trie backed by the given data directory. State left by
// a hard-killed run can make lbcd panic while opening it; the recover below
// turns that into an error so the daemon's rebuild path handles it like any
// other unusable state instead of crashing the process.
func Open(dataDir string) (ct *claimtrie.ClaimTrie, err error) {
	param.SetNetwork(wire.MainNet)
	cfg := config.DefaultConfig
	cfg.Params = param.MainNet
	cfg.RamTrie = true
	cfg.DataDir = dataDir
	defer func() {
		if r := recover(); r != nil {
			ct = nil
			err = fmt.Errorf("open claim trie: %v", r)
		}
	}()
	return newClaimTrie(cfg)
}

// undoEntry records one mutation of the unspent-output set so a failed range
// can be rolled back exactly. added marks an output registered by this range;
// a non-added entry carries the identity this range spent.
type undoEntry struct {
	op       wire.OutPoint
	identity Unspent
	added    bool
}

// Extractor turns blocks into the change set the claim trie consumes. It
// tracks unspent claim outputs so a spend can recover the name and claim ID
// from the previous output script. Mutations are recorded for rollback: a
// range that fails must leave the extractor exactly as it was, or a retry of
// the same height would silently skip spends whose outputs the failed attempt
// already consumed from the map.
type Extractor struct {
	utxos      map[wire.OutPoint]Unspent
	undo       []undoEntry
	recordUndo bool
}

// NewExtractor returns an extractor with an empty unspent set. Its mutations
// are recorded for rollback.
func NewExtractor() *Extractor {
	return &Extractor{utxos: make(map[wire.OutPoint]Unspent), recordUndo: true}
}

// ForRebuild returns an extractor that does not record undo entries. A rebuild
// never rolls back, and recording every mutation across the whole coverage
// would accumulate without bound on a full chain.
func ForRebuild() *Extractor {
	return &Extractor{utxos: make(map[wire.OutPoint]Unspent)}
}

// UTXOCount is the number of unspent claim outputs tracked so far.
func (e *Extractor) UTXOCount() int { return len(e.utxos) }

// Begin opens a rollback window. Rollback undoes every mutation recorded
// since the last Begin; a successful range needs no commit step because the
// next Begin clears the log.
func (e *Extractor) Begin() { e.undo = e.undo[:0] }

// Rollback restores the unspent set to its state at the start of the window,
// undoing registrations and restoring spent scripts in reverse order.
func (e *Extractor) Rollback() {
	for i := len(e.undo) - 1; i >= 0; i-- {
		u := e.undo[i]
		if u.added {
			delete(e.utxos, u.op)
		} else {
			e.utxos[u.op] = u.identity
		}
	}
	e.undo = e.undo[:0]
}

// ChangesForBlock mirrors lbcd's claimtrie chain converter, skipping claim
// scripts that cannot be parsed instead of failing on them. Coinbase inputs
// are skipped; claim outputs are recorded as unspent identities. A spent
// output whose identity is unknown (created before the tracked coverage) is
// skipped, the same honesty gap the event log has for mid-history spends.
func (e *Extractor) ChangesForBlock(txs []*wire.MsgTx) ([]change.Change, error) {
	var changes []change.Change
	for _, tx := range txs {
		if isCoinbase(tx) {
			continue
		}

		for _, txIn := range tx.TxIn {
			prev := txIn.PreviousOutPoint
			id, ok := e.utxos[prev]
			if !ok {
				continue
			}
			delete(e.utxos, prev)
			if e.recordUndo {
				e.undo = append(e.undo, undoEntry{op: prev, identity: id})
			}

			chg := change.Change{
				Name:     id.Name,
				OutPoint: prev,
				Type:     change.SpendClaim,
			}
			switch id.Opcode {
			case txscript.OP_CLAIMNAME:
				chg.ClaimID = change.NewClaimID(prev)
			case txscript.OP_UPDATECLAIM:
				chg.ClaimID = id.ClaimID
			case txscript.OP_SUPPORTCLAIM:
				chg.Type = change.SpendSupport
				chg.ClaimID = id.ClaimID
			}
			changes = append(changes, chg)
		}

		for i, txOut := range tx.TxOut {
			cs, err := txscript.ExtractClaimScript(txOut.PkScript)
			if err != nil {
				// Not a claim script, or one that cannot be parsed. The event
				// log counts these as malformed and keeps going; the trie skips
				// them too, because failing would wedge the daemon at a height
				// whose range already verified, and the script is unrepresentable
				// anyway — its name and opcode cannot be read.
				continue
			}

			op := wire.OutPoint{Hash: tx.TxHash(), Index: uint32(i)}
			e.utxos[op] = unspentIdentity(cs)
			if e.recordUndo {
				e.undo = append(e.undo, undoEntry{op: op, added: true})
			}

			chg := change.Change{
				Name:     cs.Name,
				OutPoint: op,
				Amount:   txOut.Value,
				Type:     change.AddClaim,
			}
			switch cs.Opcode {
			case txscript.OP_CLAIMNAME:
				chg.ClaimID = change.NewClaimID(op)
			case txscript.OP_UPDATECLAIM:
				chg.Type = change.UpdateClaim
				copy(chg.ClaimID[:], cs.ClaimID)
			case txscript.OP_SUPPORTCLAIM:
				chg.Type = change.AddSupport
				copy(chg.ClaimID[:], cs.ClaimID)
			}
			changes = append(changes, chg)
		}
	}
	return changes, nil
}

// Apply stages one block's changes into the trie. AppendBlock must follow to
// commit the height; staging alone does not advance it.
func Apply(ct *claimtrie.ClaimTrie, changes []change.Change) error {
	for _, chg := range changes {
		var err error
		switch chg.Type {
		case change.AddClaim:
			err = ct.AddClaim(chg.Name, chg.OutPoint, chg.ClaimID, chg.Amount)
		case change.UpdateClaim:
			err = ct.UpdateClaim(chg.Name, chg.OutPoint, chg.Amount, chg.ClaimID)
		case change.SpendClaim:
			err = ct.SpendClaim(chg.Name, chg.OutPoint, chg.ClaimID)
		case change.AddSupport:
			err = ct.AddSupport(chg.Name, chg.OutPoint, chg.Amount, chg.ClaimID)
		case change.SpendSupport:
			err = ct.SpendSupport(chg.Name, chg.OutPoint, chg.ClaimID)
		default:
			err = fmt.Errorf("unknown change type %d", chg.Type)
		}
		if err != nil {
			return fmt.Errorf("%s %s: %w", changeName(chg.Type), chg.OutPoint, err)
		}
	}
	return nil
}

func changeName(t change.ChangeType) string {
	switch t {
	case change.AddClaim:
		return "AddClaim"
	case change.UpdateClaim:
		return "UpdateClaim"
	case change.SpendClaim:
		return "SpendClaim"
	case change.AddSupport:
		return "AddSupport"
	case change.SpendSupport:
		return "SpendSupport"
	default:
		return "Unknown"
	}
}

// unspentIdentity keeps the fields a later spend reads back, with the name
// copied out of the script it was parsed from.
func unspentIdentity(cs *txscript.ClaimScript) Unspent {
	id := Unspent{
		Name:   make([]byte, len(cs.Name)),
		Opcode: cs.Opcode,
	}
	copy(id.Name, cs.Name)
	copy(id.ClaimID[:], cs.ClaimID)
	return id
}

func isCoinbase(tx *wire.MsgTx) bool {
	return len(tx.TxIn) == 1 && tx.TxIn[0].PreviousOutPoint.Index == 0xffffffff
}
