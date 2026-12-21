package trie

import (
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

// TestDeclaringValuesWhitelist pins the whitelist and the skip policy every
// derived view shares: only claim_name and update_claim with a decodable value
// pass, and a skipped event never appears in the output.
func TestDeclaringValuesWhitelist(t *testing.T) {
	events := []chain.Event{
		{Height: 1, Op: opClaimName, Name: "alpha", ClaimID: "c1", Value: v2Value("hello")},
		{Height: 2, Op: opUpdateClaim, Name: "beta", ClaimID: "c2", Value: v2Value("world")},
		{Height: 3, Op: "support_claim", Name: "gamma", ClaimID: "c3", Value: v2Value("ignored")},
		{Height: 4, Op: opClaimName, Name: "delta", ClaimID: "c4", Value: []byte(`{"ver":`)},
		{Height: 5, Op: opClaimName, Name: "eps", ClaimID: "c5", Value: nil},
		{Height: 6, Op: "claim_spend", Name: "zeta", ClaimID: "c6", Value: v2Value("spent")},
	}
	out := declaringValues(events)
	if len(out) != 2 {
		t.Fatalf("declared values = %d, want 2: supports, malformed values, empty values, and spends skipped", len(out))
	}
	if out[0].ev.Op != opClaimName || out[0].ev.Name != "alpha" || out[0].meta == nil || out[0].meta.Title != "hello" {
		t.Errorf("first declared value = %+v %+v, want alpha with title hello", out[0].ev, out[0].meta)
	}
	if out[1].ev.Op != opUpdateClaim || out[1].ev.Name != "beta" || out[1].meta == nil || out[1].meta.Title != "world" {
		t.Errorf("second declared value = %+v %+v, want beta with title world", out[1].ev, out[1].meta)
	}
}
