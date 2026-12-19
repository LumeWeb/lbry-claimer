package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/source"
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
	if len(res.Headers) != 11 || len(res.Events) != 15 || len(res.Proofs) != 15 {
		t.Fatalf("headers=%d events=%d proofs=%d", len(res.Headers), len(res.Events), len(res.Proofs))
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
	if m.HeaderRoot == "" || m.EventRoot == "" || m.TipHash == "" || m.ProofCount != 15 {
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
	if len(raw) < chain.HeaderSize {
		t.Fatalf("header file is %d bytes, want at least %d", len(raw), chain.HeaderSize)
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

func TestProofTamper(t *testing.T) {
	res, err := fixtureScanner(t).Scan(context.Background(), 145000, 145010)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := Write(dir, res); err != nil {
		t.Fatal(err)
	}
	proofPath := filepath.Join(dir, proofsName)
	raw, err := os.ReadFile(proofPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitN(raw, []byte{'\n'}, 2)
	var p TxProof
	if err := json.Unmarshal(lines[0], &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Branch) == 0 {
		t.Fatal("proof has no branch")
	}
	if p.Branch[0][0] == '0' {
		p.Branch[0] = "1" + p.Branch[0][1:]
	} else {
		p.Branch[0] = "0" + p.Branch[0][1:]
	}
	line, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proofPath, append(append(line, '\n'), lines[1]...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil {
		t.Fatal("verify accepted a changed merkle branch")
	}

	// Dropping a proof must also fail, even if the remaining lines are valid.
	if err := os.WriteFile(proofPath, raw[:len(raw)-len(lines[1])], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil {
		t.Fatal("verify accepted a missing proof")
	}
}

func TestEventProofRejectsConsistentRewrite(t *testing.T) {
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
	events[0].Amount++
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
	if _, err := Verify(dir); err == nil {
		t.Fatal("verify accepted an event whose amount is not in the transaction")
	}
}

// TestCommitmentIdentities pins the strings that every published archive
// carries. The format name is written into each manifest and the two domain
// separators are hashed into every root, so changing one silently invalidates
// every range already written. Nothing is released yet, so the change is free
// now and expensive later.
func TestCommitmentIdentities(t *testing.T) {
	if Format != "lbry-index/1" {
		t.Errorf("Format = %q, want lbry-index/1", Format)
	}
	if headerDomain == eventDomain {
		t.Error("header and event domain separators collide")
	}
	for name, d := range map[string]string{"header": headerDomain, "event": eventDomain} {
		if !strings.HasPrefix(d, "lbry-index/") {
			t.Errorf("%s domain %q left the project namespace", name, d)
		}
	}
}
