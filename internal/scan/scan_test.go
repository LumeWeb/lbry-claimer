package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.lumeweb.com/lbry-claimer/internal/source"
	lbrychain "go.lumeweb.com/liblbry/chain"
)

func fixtureScanner(t *testing.T) *Scanner {
	t.Helper()
	src, err := source.NewFixture("../source/testdata/blocks")
	if err != nil {
		t.Fatal(err)
	}
	return New(src)
}

func TestScanFixture(t *testing.T) {
	res, err := fixtureScanner(t).Scan(context.Background(), 145000, 145010)
	if err != nil {
		t.Fatal(err)
	}
	// The 15 events sit in two blocks, so two transaction-ID records exist.
	if len(res.Headers) != 11 || len(res.Events) != 15 || len(res.TxIDBlocks) != 2 {
		t.Fatalf("headers=%d events=%d txid blocks=%d", len(res.Headers), len(res.Events), len(res.TxIDBlocks))
	}
	if res.Events[0].Height != 145002 {
		t.Fatalf("first event height = %d", res.Events[0].Height)
	}
	wantRaw, err := os.ReadFile("events-145000-145010.jsonl")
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

func TestWriteVerifyAndTamper(t *testing.T) {
	res, err := fixtureScanner(t).Scan(context.Background(), 145000, 145010)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m, err := Write(dir, res)
	if err != nil {
		t.Fatal(err)
	}
	if m.HeaderRoot == "" || m.EventRoot == "" || m.TxIDRoot == "" || m.TipHash == "" {
		t.Fatalf("incomplete manifest: %+v", m)
	}
	got, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.EventRoot != m.EventRoot || got.HeaderRoot != m.HeaderRoot {
		t.Fatalf("verify manifest changed: %+v", got)
	}

	// A one-byte event change must break the root.
	eventsPath := filepath.Join(dir, eventsName)
	raw, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(raw, []byte(`"amount":100000000`), []byte(`"amount":100000001`), 1)
	if bytes.Equal(changed, raw) {
		t.Fatal("tamper fixture did not change")
	}
	if err := os.WriteFile(eventsPath, changed, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil {
		t.Fatal("verify accepted a changed event")
	}

	// Restore events, then change the first header byte. Headers are a flat run
	// of 112-byte records, so there is no line to edit: flip byte zero.
	if err := os.WriteFile(eventsPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	headersPath := filepath.Join(dir, headersName)
	raw, err = os.ReadFile(headersPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < lbrychain.HeaderSize {
		t.Fatalf("header file is %d bytes, want at least %d", len(raw), lbrychain.HeaderSize)
	}
	changed = append([]byte(nil), raw...)
	if changed[0] == 0 {
		changed[0] = 1
	} else {
		changed[0] = 0
	}
	if err := os.WriteFile(headersPath, changed, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil {
		t.Fatal("verify accepted a changed header")
	}

	// A header file whose length is not a multiple of 112 must be rejected.
	if err := os.WriteFile(headersPath, changed[:len(changed)-1], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil {
		t.Fatal("verify accepted a truncated header file")
	}
}

func TestScanRangeErrors(t *testing.T) {
	s := fixtureScanner(t)
	if _, err := s.Scan(context.Background(), 10, 9); err == nil {
		t.Fatal("expected reversed range error")
	}
	if _, err := s.Scan(context.Background(), -1, 9); err == nil {
		t.Fatal("expected negative range error")
	}
}

func TestTxIDTamper(t *testing.T) {
	res, err := fixtureScanner(t).Scan(context.Background(), 145000, 145010)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := Write(dir, res); err != nil {
		t.Fatal(err)
	}
	txidsPath := filepath.Join(dir, txidsName)
	raw, err := os.ReadFile(txidsPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitN(raw, []byte{'\n'}, 2)
	var rec BlockTxIDs
	if err := json.Unmarshal(lines[0], &rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.TxIDs) == 0 {
		t.Fatal("record has no transaction ids")
	}
	// Flip the first character of the first ID: the recomputed merkle root no
	// longer matches the header, so inclusion must fail.
	id := rec.TxIDs[0]
	if id[0] == '0' {
		rec.TxIDs[0] = "1" + id[1:]
	} else {
		rec.TxIDs[0] = "0" + id[1:]
	}
	line, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(txidsPath, append(append(line, '\n'), lines[1]...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "merkle root") {
		t.Fatalf("verify accepted or misreported a changed tx id: %v", err)
	}

	// Dropping every record but the first must fail on the file root, even
	// though the surviving line is well formed and checks out against its
	// header.
	single := append(append([]byte(nil), lines[0]...), '\n')
	if err := os.WriteFile(txidsPath, single, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "txid root") {
		t.Fatalf("verify accepted a missing tx id record: %v", err)
	}
}

// TestEventInclusionRejectsForeignTx rewrites an event to point at a
// transaction that is not in its block, then commits the rewrite consistently:
// the event root is recomputed and the manifest updated. Inclusion must still
// reject it, because the ID is not among the block's recorded transactions.
// Event content is out of scope here -- verification no longer re-derives
// amounts or scripts from raw transactions.
func TestEventInclusionRejectsForeignTx(t *testing.T) {
	res, err := fixtureScanner(t).Scan(context.Background(), 145000, 145010)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m, err := Write(dir, res)
	if err != nil {
		t.Fatal(err)
	}
	eventsPath := filepath.Join(dir, eventsName)
	_, events, err := verifyEvents(eventsPath, m.From, m.To)
	if err != nil {
		t.Fatal(err)
	}
	// Event 0 is a claim at height 145002; no spend in the fixture resolves
	// it, so inclusion is the only check that can see the rewrite.
	events[0].TxID = strings.Repeat("ff", 32)
	newRoot, err := writeEvents(eventsPath, events)
	if err != nil {
		t.Fatal(err)
	}
	m.EventRoot = newRoot
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, manifestName), append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "not in block") {
		t.Fatalf("verify accepted or misreported a foreign tx id: %v", err)
	}
}

// TestCommitmentIdentities pins the strings that every published archive
// carries. The format name is written into each manifest and the domain
// separators are hashed into every root, so changing one silently invalidates
// every range already written. Nothing is released yet, so the change is free
// now and expensive later.
func TestCommitmentIdentities(t *testing.T) {
	if Format != "lbry-index/1" {
		t.Errorf("Format = %q, want lbry-index/1", Format)
	}
	domains := []string{headerDomain, eventDomain, txidDomain, valueDomain}
	for i := 0; i < len(domains); i++ {
		for j := i + 1; j < len(domains); j++ {
			if domains[i] == domains[j] {
				t.Error("domain separators collide")
			}
		}
	}
	for name, d := range map[string]string{"header": headerDomain, "event": eventDomain, "txid": txidDomain, "value": valueDomain} {
		if !strings.HasPrefix(d, "lbry-index/") {
			t.Errorf("%s domain %q left the project namespace", name, d)
		}
	}
}

// reorderSource returns later heights first, so arrival order is the reverse
// of height order, and records how many fetches were in flight at once.
type reorderSource struct {
	source.BlockSource
	mu          sync.Mutex
	inflight    int
	maxInflight int
}

func (r *reorderSource) RawBlockAt(ctx context.Context, height int64) ([]byte, string, error) {
	r.mu.Lock()
	r.inflight++
	if r.inflight > r.maxInflight {
		r.maxInflight = r.inflight
	}
	r.mu.Unlock()
	time.Sleep(time.Duration(145010-height) * 5 * time.Millisecond)
	raw, hash, err := r.BlockSource.RawBlockAt(ctx, height)
	r.mu.Lock()
	r.inflight--
	r.mu.Unlock()
	return raw, hash, err
}

// TestScanAppliesInHeightOrder feeds fetches out of order and asserts the
// applied result is still height-ordered: the link check and the spend index
// see ascending heights even though the network returned them descending.
func TestScanAppliesInHeightOrder(t *testing.T) {
	fixture, err := source.NewFixture("../source/testdata/blocks")
	if err != nil {
		t.Fatal(err)
	}
	src := &reorderSource{BlockSource: fixture}
	sc := New(src)
	sc.FetchConcurrency = 8
	res, err := sc.Scan(context.Background(), 145000, 145010)
	if err != nil {
		t.Fatal(err)
	}
	if src.maxInflight < 2 {
		t.Fatalf("max in-flight fetches = %d, want > 1: the concurrency path never ran", src.maxInflight)
	}
	if src.maxInflight > 8 {
		t.Fatalf("max in-flight fetches = %d, want <= 8: the window bound leaked", src.maxInflight)
	}
	for i, h := range res.Headers {
		if h.Height != 145000+int64(i) {
			t.Fatalf("header %d has height %d", i, h.Height)
		}
		if i > 0 && h.PrevHash != res.Headers[i-1].Hash {
			t.Fatalf("header %d does not link to the previous header", i)
		}
	}
	if len(res.Events) == 0 || res.Events[0].Height != 145002 {
		t.Fatalf("first event height = %v, want 145002", res.Events[0].Height)
	}
}
