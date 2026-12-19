// Ported from the reference implementation's internal/claim/spend_test.go.
// The rebuild's SpendIndex has the same surface, so the tests are carried over
// unchanged apart from the package-local helpers they need.
package claim

import (
	"testing"

	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/wire"
	"go.lumeweb.com/lbry-claimer/internal/chain"
)

func testHash(t *testing.T, s string) chainhash.Hash {
	t.Helper()
	h, err := chainhash.NewHashFromStr(s)
	if err != nil {
		t.Fatal(err)
	}
	return *h
}

func TestSpendIndex(t *testing.T) {
	idx := NewSpendIndex()
	txid := "1111111111111111111111111111111111111111111111111111111111111111"
	idx.Add(chain.Event{TxID: txid, Vout: 2, Op: "claim", ClaimID: "cid"})
	if idx.Len() != 1 {
		t.Fatalf("len = %d", idx.Len())
	}

	h := testHash(t, txid)
	ev, ok := idx.Apply(100, chain.Spend{
		PrevOut:     wire.OutPoint{Hash: h, Index: 2},
		SpenderTxID: h,
		SpenderVout: 0,
	})
	if !ok {
		t.Fatal("spend not resolved")
	}
	if ev.ClaimID != "cid" || ev.Op != OpClaimSpend || ev.SpendTxID != txid || ev.Height != 100 {
		t.Fatalf("event = %+v", ev)
	}
	if _, ok := idx.Apply(101, chain.Spend{PrevOut: wire.OutPoint{Hash: h, Index: 2}}); ok {
		t.Fatal("double spend resolved")
	}
	if idx.Len() != 0 {
		t.Fatalf("len = %d", idx.Len())
	}
	if _, ok := idx.Apply(102, chain.Spend{PrevOut: wire.OutPoint{Hash: h, Index: 3}}); ok {
		t.Fatal("unknown outpoint resolved")
	}
}

func TestProcessBlockOrder(t *testing.T) {
	txid := "2222222222222222222222222222222222222222222222222222222222222222"
	h := testHash(t, txid)
	idx := NewSpendIndex()
	info := &chain.BlockInfo{
		Height: 7,
		Events: []chain.Event{
			{TxID: txid, Vout: 1, Op: "claim", ClaimID: "a"},
			{TxID: txid, Vout: 2, Op: "claim", ClaimID: "b"},
		},
		Spends: []chain.Spend{
			{PrevOut: wire.OutPoint{Hash: h, Index: 1}, SpenderTxID: h, SpenderVout: 0},
			{PrevOut: wire.OutPoint{Hash: h, Index: 9}, SpenderTxID: h, SpenderVout: 1},
		},
	}
	events := idx.ProcessBlock(info)
	if len(events) != 3 {
		t.Fatalf("events = %d: %+v", len(events), events)
	}
	if events[0].ClaimID != "a" || events[1].ClaimID != "b" || events[2].Op != OpClaimSpend || events[2].ClaimID != "a" {
		t.Fatalf("order = %+v", events)
	}
	if err := CheckSpendEvents(events); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateSpendAndClaimPair(t *testing.T) {
	oldTx := "3333333333333333333333333333333333333333333333333333333333333333"
	newTx := "4444444444444444444444444444444444444444444444444444444444444444"
	oldHash := testHash(t, oldTx)
	newHash := testHash(t, newTx)
	idx := NewSpendIndex()
	info := &chain.BlockInfo{
		Height: 8,
		Events: []chain.Event{
			// The update's new output is a claim output at the new outpoint.
			{TxID: newTx, Vout: 0, Op: "update_claim", ClaimID: "same-claim"},
		},
		Spends: []chain.Spend{
			// The same transaction spends the previous outpoint.
			{PrevOut: wire.OutPoint{Hash: oldHash, Index: 0}, SpenderTxID: newHash, SpenderVout: 1},
		},
	}
	idx.Add(chain.Event{TxID: oldTx, Vout: 0, Op: "claim", ClaimID: "same-claim"})

	events := idx.ProcessBlock(info)
	if len(events) != 2 {
		t.Fatalf("events = %+v", events)
	}
	if events[0].Op != "update_claim" || events[0].ClaimID != "same-claim" {
		t.Fatalf("claim half = %+v", events[0])
	}
	if events[1].Op != OpClaimSpend || events[1].ClaimID != "same-claim" ||
		events[1].TxID != oldTx || events[1].Vout != 0 {
		t.Fatalf("spend half = %+v", events[1])
	}
	if err := CheckSpendEvents(events); err != nil {
		t.Fatal(err)
	}
}

func TestUnresolvedSpendFromCheckpoint(t *testing.T) {
	txid := "5555555555555555555555555555555555555555555555555555555555555555"
	h := testHash(t, txid)
	idx := NewSpendIndex()
	idx.MarkKnown(Outpoint{TxID: txid, Vout: 4})
	ev, ok := idx.Apply(9, chain.Spend{
		PrevOut:     wire.OutPoint{Hash: h, Index: 4},
		SpenderTxID: h,
		SpenderVout: 0,
	})
	if !ok {
		t.Fatal("known checkpoint outpoint was not emitted")
	}
	if ev.Resolved || ev.ClaimID != "" || ev.TxID != txid || ev.Vout != 4 {
		t.Fatalf("event = %+v", ev)
	}
	if err := CheckSpendEvents([]chain.Event{ev}); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreRemovesAlreadySpentClaims(t *testing.T) {
	txid := "6666666666666666666666666666666666666666666666666666666666666666"
	hash := testHash(t, txid)
	idx := NewSpendIndex()
	idx.Restore([]chain.Event{
		{TxID: txid, Vout: 0, Op: "claim", ClaimID: "live"},
		{TxID: txid, Vout: 1, Op: "claim", ClaimID: "spent"},
		{TxID: txid, Vout: 1, Op: OpClaimSpend, ClaimID: "spent", Resolved: true, SpendTxID: txid},
	})
	if idx.Len() != 1 {
		t.Fatalf("len = %d", idx.Len())
	}
	if _, ok := idx.Apply(10, chain.Spend{PrevOut: wire.OutPoint{Hash: hash, Index: 1}}); ok {
		t.Fatal("restored spent outpoint resolved")
	}
	ev, ok := idx.Apply(10, chain.Spend{PrevOut: wire.OutPoint{Hash: hash, Index: 0}})
	if !ok || ev.ClaimID != "live" {
		t.Fatalf("live outpoint = %+v ok=%v", ev, ok)
	}
}

func TestRestoreUnresolvedMarkerStaysKnown(t *testing.T) {
	txid := "7777777777777777777777777777777777777777777777777777777777777777"
	hash := testHash(t, txid)
	idx := NewSpendIndex()
	idx.Restore([]chain.Event{{TxID: txid, Vout: 3, Op: OpClaimSpend, Resolved: false, SpendTxID: txid}})
	ev, ok := idx.Apply(11, chain.Spend{PrevOut: wire.OutPoint{Hash: hash, Index: 3}})
	if !ok || ev.Resolved {
		t.Fatalf("event = %+v ok=%v", ev, ok)
	}
}

// TestCheckSpendEventsRejectsBadRows covers the invariants the verifier relies
// on. The reference suite did not test the reject path, only that good rows
// pass.
func TestCheckSpendEventsRejectsBadRows(t *testing.T) {
	good := chain.Event{Op: OpClaimSpend, Resolved: true, ClaimID: "c", SpendTxID: "tx"}
	for name, bad := range map[string]chain.Event{
		"unresolved with claim id":  {Op: OpClaimSpend, ClaimID: "c"},
		"resolved without claim id": {Op: OpClaimSpend, Resolved: true, SpendTxID: "tx"},
		"resolved without spender":  {Op: OpClaimSpend, Resolved: true, ClaimID: "c"},
		"resolved with value":       {Op: OpClaimSpend, Resolved: true, ClaimID: "c", SpendTxID: "tx", ValueLen: 10},
	} {
		if err := CheckSpendEvents([]chain.Event{bad}); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if err := CheckSpendEvents([]chain.Event{good}); err != nil {
		t.Errorf("good row rejected: %v", err)
	}
	if err := CheckSpendEvents([]chain.Event{{Op: "claim_name", ClaimID: "c"}}); err != nil {
		t.Errorf("non-spend row rejected: %v", err)
	}
}
