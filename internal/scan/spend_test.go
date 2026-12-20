package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/claim"
	"go.lumeweb.com/lbry-claimer/internal/source"
)

// The spend fixture is a window taken from live chain data. It was chosen
// because claim aabf0146c1523b4319ed74f062263225db62e086 is created at 145151
// and then spent three more times inside the same window, so every spend
// resolves without any state carried in from before the range.
const (
	spendFixtureDir = "../source/testdata/spends"
	spendFrom       = 145151
	spendTo         = 145161
	spentClaimID    = "aabf0146c1523b4319ed74f062263225db62e086"
	spentName       = "ucberkeley-vHUDJ4w4GHg"
	spendCreateHt   = 145151
	spendGoldenFile = "events-145151-145161.jsonl"
	// opClaimName has no constant in the claim package; only the spend op does.
	opClaimName = "claim_name"
)

func spendFixtureScanner(t *testing.T) *Scanner {
	t.Helper()
	src, err := source.NewFixture(spendFixtureDir)
	if err != nil {
		t.Fatal(err)
	}
	return New(src)
}

func TestScanSpendFixture(t *testing.T) {
	res, err := spendFixtureScanner(t).Scan(context.Background(), spendFrom, spendTo)
	if err != nil {
		t.Fatal(err)
	}
	// The 11 events sit in four blocks, so four transaction-ID records exist.
	if len(res.Headers) != 11 || len(res.Events) != 11 || len(res.TxIDBlocks) != 4 {
		t.Fatalf("headers=%d events=%d txid blocks=%d", len(res.Headers), len(res.Events), len(res.TxIDBlocks))
	}

	wantRaw, err := os.ReadFile(spendGoldenFile)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Split(strings.TrimSpace(string(wantRaw)), "\n")
	if len(want) != len(res.Events) {
		t.Fatalf("want %d events, got %d", len(want), len(res.Events))
	}
	for i, ev := range res.Events {
		got, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want[i] {
			t.Fatalf("event %d\n got %s\nwant %s", i, got, want[i])
		}
	}
}

// TestSpendFixtureResolvesSpends is the reason this fixture exists. The spend
// index has to match a spend to the claim output it spends, and it can only do
// that if it saw the creation first. Four of the eleven events are spends, all
// resolved, all on one claim created inside the range.
func TestSpendFixtureResolvesSpends(t *testing.T) {
	res, err := spendFixtureScanner(t).Scan(context.Background(), spendFrom, spendTo)
	if err != nil {
		t.Fatal(err)
	}

	created := false
	spends := 0
	for _, ev := range res.Events {
		if ev.Op == opClaimName && ev.ClaimID == spentClaimID {
			created = true
			if ev.Height != spendCreateHt {
				t.Fatalf("%s created at height %d, want %d", spentClaimID, ev.Height, spendCreateHt)
			}
			if ev.Name != spentName {
				t.Fatalf("created claim name %q, want %q", ev.Name, spentName)
			}
			continue
		}
		if ev.Op != claim.OpClaimSpend {
			continue
		}
		spends++
		if !ev.Resolved {
			t.Fatalf("height %d: spend of %s is unresolved", ev.Height, ev.ClaimID)
		}
		if ev.ClaimID != spentClaimID {
			t.Fatalf("height %d: spent %s, want %s", ev.Height, ev.ClaimID, spentClaimID)
		}
		if ev.SpendTxID == "" {
			t.Fatalf("height %d: resolved spend has no spender tx", ev.Height)
		}
	}

	if !created {
		t.Fatal("fixture does not contain the creation of the spent claim")
	}
	if spends != 4 {
		t.Fatalf("spend events = %d, want 4", spends)
	}
}

// TestMidHistoryScanDropsSpendEvents records the hazard the mid-history guard
// exists to prevent, measured rather than assumed. Starting this window at
// 145157 puts the spends in range but drops the 145151 creation. The spend of
// the output that creation produced is not reported as unresolved -- it is not
// reported at all. The event log shrinks from eleven rows to nine and the
// spend count from four to three, with no error anywhere. A reader comparing
// two outputs would see a different chain of facts and nothing would say so.
func TestMidHistoryScanDropsSpendEvents(t *testing.T) {
	full, err := spendFixtureScanner(t).Scan(context.Background(), spendFrom, spendTo)
	if err != nil {
		t.Fatal(err)
	}
	mid, err := spendFixtureScanner(t).Scan(context.Background(), 145157, spendTo)
	if err != nil {
		t.Fatal(err)
	}

	countSpends := func(res *Result) int {
		n := 0
		for _, ev := range res.Events {
			if ev.Op == claim.OpClaimSpend {
				n++
			}
		}
		return n
	}

	if got, want := countSpends(full), 4; got != want {
		t.Fatalf("full range spends = %d, want %d", got, want)
	}
	if got, want := countSpends(mid), 3; got != want {
		t.Fatalf("mid-history spends = %d, want %d (the dropped spend is the guard's reason to exist)", got, want)
	}
	if len(mid.Events) >= len(full.Events) {
		t.Fatalf("mid-history events = %d, want fewer than %d", len(mid.Events), len(full.Events))
	}
}

// TestSpendFixtureVerifiesAsChain checks the spend window writes an output
// directory that VerifyChain accepts, so the fixture is usable end to end and
// not only through Scan.
func TestSpendFixtureVerifiesAsChain(t *testing.T) {
	res, err := spendFixtureScanner(t).Scan(context.Background(), spendFrom, spendTo)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	dir := filepath.Join(base, "00145151-00145161")
	if _, err := Write(dir, res); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyChain(base)
	if err != nil {
		t.Fatal(err)
	}
	if report.From != spendFrom || report.To != spendTo {
		t.Fatalf("chain %d..%d, want %d..%d", report.From, report.To, spendFrom, spendTo)
	}
	if report.Events != 11 {
		t.Fatalf("events=%d, want 11", report.Events)
	}
}

// TestScanCarriesSpendStateAcrossRanges pins that spend state persists across
// Scan calls on one scanner. The fixture claim is created at 145151 and its
// create outpoint is spent at 145157; splitting the window at 145154 -- what
// scan depth does -- puts the creation and the spend in different calls.
// Without persistent state the spend is dropped silently: the hazard the
// mid-history guard exists to prevent, reproduced inside a single run.
func TestScanCarriesSpendStateAcrossRanges(t *testing.T) {
	s := spendFixtureScanner(t)
	first, err := s.Scan(context.Background(), spendFrom, 145154)
	if err != nil {
		t.Fatal(err)
	}
	createTxID := ""
	for _, ev := range first.Events {
		if ev.Op == opClaimName && ev.ClaimID == spentClaimID {
			createTxID = ev.TxID
		}
	}
	if createTxID == "" {
		t.Fatal("first range holds no creation of the spent claim")
	}

	second, err := s.Scan(context.Background(), 145155, spendTo)
	if err != nil {
		t.Fatal(err)
	}
	spends := 0
	for _, ev := range second.Events {
		if ev.Op == claim.OpClaimSpend && ev.ClaimID == spentClaimID && ev.TxID == createTxID {
			spends++
		}
	}
	if spends != 1 {
		t.Fatalf("cross-range spends of the created claim = %d, want 1", spends)
	}
}
