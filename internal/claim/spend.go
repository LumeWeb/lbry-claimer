package claim

import (
	"fmt"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

const OpClaimSpend = "claim_spend"

// Outpoint identifies a transaction output.
type Outpoint struct {
	TxID string
	Vout uint32
}

func outpointOf(ev chain.Event) Outpoint {
	return Outpoint{TxID: ev.TxID, Vout: ev.Vout}
}

// SpendIndex is the unspent claim-outpoint map derived from OpClaimSpend
// events. It is not a claimtrie: it only answers "which claim created this
// output?".
type SpendIndex struct {
	unspent map[Outpoint]string
	// known holds outpoints a scan checkpoint says are claims. A spend of a
	// known outpoint with no metadata is recorded unresolved instead of being
	// mistaken for an ordinary input.
	known map[Outpoint]struct{}
}

func NewSpendIndex() *SpendIndex {
	return &SpendIndex{
		unspent: make(map[Outpoint]string),
		known:   make(map[Outpoint]struct{}),
	}
}

// MarkKnown records an outpoint as a claim from a scan checkpoint. A spend of a
// known outpoint with no metadata becomes an unresolved row, not an ordinary
// input.
func (s *SpendIndex) MarkKnown(op Outpoint) {
	s.known[op] = struct{}{}
}

// Restore rebuilds unspent state from a previous archive. Claim outputs are
// added and spend rows remove the outpoint they spent, so a scan --prev does
// not resurrect claims that were already spent before the new range.
func (s *SpendIndex) Restore(events []chain.Event) {
	for _, ev := range events {
		if ev.Op == OpClaimSpend {
			op := Outpoint{TxID: ev.TxID, Vout: ev.Vout}
			if !ev.Resolved {
				// An unresolved row means the previous archive knew this
				// outpoint was a claim but had no metadata. Keep that fact so
				// a later spend is reported, not mistaken for an ordinary input.
				s.MarkKnown(op)
			} else {
				delete(s.known, op)
			}
			delete(s.unspent, op)
			continue
		}
		s.Add(ev)
	}
}

func (s *SpendIndex) Len() int { return len(s.unspent) }

// Add records a claim output. Supports and updates are outputs too; the latest
// one for an outpoint wins.
func (s *SpendIndex) Add(ev chain.Event) {
	if ev.Op == OpClaimSpend || ev.ClaimID == "" {
		return
	}
	s.unspent[outpointOf(ev)] = ev.ClaimID
}

// Apply spends one input. It returns a claim_spend event when the outpoint is
// a known claim; the second result is false for ordinary inputs, which are the
// vast majority.
func (s *SpendIndex) Apply(height int64, sp chain.Spend) (chain.Event, bool) {
	key := Outpoint{TxID: sp.PrevOut.Hash.String(), Vout: sp.PrevOut.Index}
	claimID, ok := s.unspent[key]
	if !ok {
		if _, known := s.known[key]; known {
			delete(s.known, key)
			return chain.Event{
				Height:    height,
				TxID:      key.TxID,
				Vout:      key.Vout,
				Op:        OpClaimSpend,
				Resolved:  false,
				SpendTxID: sp.SpenderTxID.String(),
				SpendVin:  sp.SpenderVout,
			}, true
		}
		return chain.Event{}, false
	}
	delete(s.unspent, key)
	delete(s.known, key)
	return chain.Event{
		Height:    height,
		TxID:      key.TxID,
		Vout:      key.Vout,
		Op:        OpClaimSpend,
		ClaimID:   claimID,
		Resolved:  true,
		SpendTxID: sp.SpenderTxID.String(),
		SpendVin:  sp.SpenderVout,
	}, true
}

// ProcessBlock adds the block's claim outputs, then resolves its inputs. Claim
// outputs are returned first, so the archive's existing event order is
// preserved. Because outputs are added before spends, a same-block spend also
// resolves.
func (s *SpendIndex) ProcessBlock(info *chain.BlockInfo) []chain.Event {
	if info == nil {
		return nil
	}
	out := make([]chain.Event, 0, len(info.Events)+len(info.Spends))
	for _, ev := range info.Events {
		out = append(out, ev)
		s.Add(ev)
	}
	for _, sp := range info.Spends {
		if ev, ok := s.Apply(info.Height, sp); ok {
			out = append(out, ev)
		}
	}
	return out
}

// CheckSpendEvents validates the invariants a spend row must satisfy. It is
// used by tests and archive verification.
func CheckSpendEvents(events []chain.Event) error {
	for i, ev := range events {
		if ev.Op != OpClaimSpend {
			continue
		}
		if !ev.Resolved {
			if ev.ClaimID != "" {
				return fmt.Errorf("event %d: unresolved spend row has a claim_id", i)
			}
			continue
		}
		if ev.ClaimID == "" {
			return fmt.Errorf("event %d: spend row has no claim_id", i)
		}
		if ev.SpendTxID == "" {
			return fmt.Errorf("event %d: spend row has no spend_txid", i)
		}
		if ev.ValueLen != 0 || ev.ValueSHA256 != "" {
			return fmt.Errorf("event %d: spend row must not carry a value", i)
		}
	}
	return nil
}
