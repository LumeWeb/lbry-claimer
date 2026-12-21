package trie

import (
	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
)

// declaredValue pairs one declaring event with its decoded claim value.
type declaredValue struct {
	ev   chain.Event
	meta *claim.ValueMeta
}

// declaringValues yields the decoded values of events that declare claims: the
// two ops that create or update a claim, carrying a non-empty value whose
// envelope decodes. Malformed values and values carrying nothing readable are
// skipped, not fatal. Every derived view filters on this same whitelist, so the
// policy lives here once instead of in each RowsFrom. The channel view does not
// use it: its loop owns signature verification and its own stats counters.
func declaringValues(events []chain.Event) []declaredValue {
	var out []declaredValue
	for _, ev := range events {
		if (ev.Op != opClaimName && ev.Op != opUpdateClaim) || len(ev.Value) == 0 {
			continue
		}
		m, status := claim.Decode(ev.Value)
		if status != claim.MetaOK || m == nil {
			continue
		}
		out = append(out, declaredValue{ev: ev, meta: m})
	}
	return out
}
