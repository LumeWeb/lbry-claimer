package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
	"go.lumeweb.com/lbry-claimer/internal/source"
)

// TestWriteValuesRoundTrip exercises the record walk directly: valued events
// become length-prefixed records in order, unvalued events are skipped, and
// verifyValues accepts the file writeValues produced and rejects damaged ones.
func TestWriteValuesRoundTrip(t *testing.T) {
	events := []chain.Event{
		{Op: "claim_name", Value: []byte("alpha")},
		{Op: "support_claim"},
		{Op: "update_claim", Value: []byte(strings.Repeat("b", 300))},
	}
	path := filepath.Join(t.TempDir(), "values.bin")
	count, root, err := writeValues(path, events)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Errorf("count = %d, want 2", count)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 4+5+4+300 {
		t.Fatalf("file is %d bytes, want %d", len(raw), 4+5+4+300)
	}
	if got := binary.LittleEndian.Uint32(raw[:4]); got != 5 {
		t.Errorf("first length prefix = %d, want 5", got)
	}
	if string(raw[4:9]) != "alpha" {
		t.Errorf("first record payload = %q, want alpha", raw[9:14])
	}

	m := &Manifest{ValueCount: count, ValueRoot: root}
	if err := verifyValues(path, m); err != nil {
		t.Fatalf("verify own file: %v", err)
	}

	damaged := append([]byte(nil), raw...)
	damaged[13] ^= 0xFF
	dmgPath := filepath.Join(t.TempDir(), "values.bin")
	if err := os.WriteFile(dmgPath, damaged, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyValues(dmgPath, m); err == nil || !strings.Contains(err.Error(), "value root") {
		t.Errorf("damaged file: err = %v, want value root mismatch", err)
	}

	truncated := raw[:len(raw)-1]
	truncPath := filepath.Join(t.TempDir(), "values.bin")
	if err := os.WriteFile(truncPath, truncated, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyValues(truncPath, m); err == nil || !strings.Contains(err.Error(), "remain") {
		t.Errorf("truncated file: err = %v, want record past end", err)
	}

	bumped := &Manifest{ValueCount: count + 1, ValueRoot: root}
	if err := verifyValues(path, bumped); err == nil || !strings.Contains(err.Error(), "manifest says") {
		t.Errorf("wrong count: err = %v, want count mismatch", err)
	}
}

// TestFixtureClaimValuesDecode is an adaptation: the reference decoder carried
// no fixture-based test, and real payloads are the material era handling has to
// survive. Every valued event in both bundled fixtures must decode to a status
// other than malformed; values without content sources still count as decoded.
// It lives here because fixture scanning lives in this package.
func TestFixtureClaimValuesDecode(t *testing.T) {
	for _, fx := range []struct {
		dir      string
		from, to int64
		label    string
	}{
		{"../source/testdata/blocks", 145000, 145010, "blocks"},
		{spendFixtureDir, spendFrom, spendTo, "spends"},
	} {
		src, err := source.NewFixture(fx.dir)
		if err != nil {
			t.Fatal(err)
		}
		res, err := New(src).Scan(context.Background(), fx.from, fx.to)
		if err != nil {
			t.Fatal(err)
		}
		var valued, ok, unsupported, sources int
		for _, ev := range res.Events {
			if len(ev.Value) == 0 {
				continue
			}
			valued++
			m, status := claim.Decode(ev.Value)
			switch status {
			case claim.MetaMalformed:
				t.Errorf("%s fixture height %d op %s: value decoded as malformed (%d bytes)",
					fx.label, ev.Height, ev.Op, len(ev.Value))
			case claim.MetaOK:
				ok++
				if m == nil {
					t.Errorf("%s fixture height %d: ok status with nil meta", fx.label, ev.Height)
				} else {
					sources += len(m.Sources)
				}
			case claim.MetaUnsupportedVersion:
				unsupported++
			default:
				t.Errorf("%s fixture height %d op %s: unexpected status %v", fx.label, ev.Height, ev.Op, status)
			}
		}
		if valued == 0 {
			t.Errorf("%s fixture produced no valued events", fx.label)
		}
		t.Logf("%s fixture: %d valued, %d ok, %d unsupported-version, %d sources",
			fx.label, valued, ok, unsupported, sources)
	}
}

// TestValuesPersistedAndVerified runs the spend fixture end to end: the range
// write stores a values.bin the manifest commits, Verify accepts it, tampering
// with the file fails on the value root, and a manifest without the value
// fields -- how a range written before values existed reads -- still verifies.
func TestValuesPersistedAndVerified(t *testing.T) {
	res, err := spendFixtureScanner(t).Scan(context.Background(), spendFrom, spendTo)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), RangeDirName(spendFrom, spendTo))
	m, err := Write(dir, res)
	if err != nil {
		t.Fatal(err)
	}
	valued := 0
	for _, ev := range res.Events {
		if len(ev.Value) > 0 {
			valued++
		}
	}
	if valued == 0 {
		t.Fatal("spend fixture produced no valued events")
	}
	if m.ValueCount != valued {
		t.Errorf("manifest value count = %d, events carry %d", m.ValueCount, valued)
	}
	if m.ValueRoot == "" {
		t.Error("manifest value root is empty")
	}
	if _, err := os.Stat(filepath.Join(dir, valuesName)); err != nil {
		t.Errorf("values.bin missing: %v", err)
	}
	if _, err := Verify(dir); err != nil {
		t.Fatalf("verify written range: %v", err)
	}

	path := filepath.Join(dir, valuesName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xFF
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "value root") {
		t.Errorf("tampered values.bin: err = %v, want value root mismatch", err)
	}

	// Strip the value fields from the manifest, as a pre-values range reads.
	manifestPath := filepath.Join(dir, manifestName)
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(rawManifest, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "value_count")
	delete(fields, "value_root")
	stripped, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, append(stripped, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err != nil {
		t.Errorf("legacy manifest should verify: %v", err)
	}
}

// TestFillEventValuesRoundTrip pairs the persisted values back onto the events
// ReadEvents returns: every valued event gets its exact bytes from the range's
// values.bin, in order, and the filled count matches the manifest.
func TestFillEventValuesRoundTrip(t *testing.T) {
	res, err := spendFixtureScanner(t).Scan(context.Background(), spendFrom, spendTo)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), RangeDirName(spendFrom, spendTo))
	m, err := Write(dir, res)
	if err != nil {
		t.Fatal(err)
	}

	events, err := ReadEvents(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != len(res.Events) {
		t.Fatalf("ReadEvents returned %d events, scan produced %d", len(events), len(res.Events))
	}
	if err := FillEventValues(dir, events); err != nil {
		t.Fatalf("FillEventValues: %v", err)
	}
	filled := 0
	for i, ev := range events {
		if len(ev.Value) == 0 {
			continue
		}
		filled++
		if !bytes.Equal(ev.Value, res.Events[i].Value) {
			t.Errorf("event %d value = %x, want %x", i, ev.Value, res.Events[i].Value)
		}
	}
	if filled != m.ValueCount {
		t.Errorf("filled %d values, manifest says %d", filled, m.ValueCount)
	}
}

// TestFillEventValuesRejectsMismatch proves the fill is honest: a tampered
// record fails the per-event hash check, and a truncated file fails the walk
// instead of silently filling fewer events. A directory written before values
// existed fills nothing and reports no error.
func TestFillEventValuesRejectsMismatch(t *testing.T) {
	res, err := spendFixtureScanner(t).Scan(context.Background(), spendFrom, spendTo)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), RangeDirName(spendFrom, spendTo))
	if _, err := Write(dir, res); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, valuesName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with the last record's payload: the event's ValueSHA256 no longer
	// matches the bytes on disk.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0xFF
	if err := os.WriteFile(path, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	events, err := ReadEvents(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := FillEventValues(dir, events); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Errorf("tampered record: err = %v, want hash mismatch", err)
	}

	// Truncate the file mid-record: the walk must fail, not stop quietly.
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	truncated := raw[:len(raw)-10]
	if err := os.WriteFile(path, truncated, 0o644); err != nil {
		t.Fatal(err)
	}
	events, err = ReadEvents(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := FillEventValues(dir, events); err == nil {
		t.Error("truncated values.bin: want an error")
	}

	// A legacy range -- events and manifest but no values.bin -- fills nothing.
	legacy := filepath.Join(t.TempDir(), RangeDirName(spendFrom, spendTo))
	if err := os.MkdirAll(legacy, 0o755); err != nil {
		t.Fatal(err)
	}
	eventsJSON, err := os.ReadFile(filepath.Join(dir, eventsName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, eventsName), eventsJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	md, err := json.MarshalIndent(map[string]any{"format": Format, "from": spendFrom, "to": spendTo}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, manifestName), append(md, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	lev, err := ReadEvents(legacy)
	if err != nil {
		t.Fatalf("read legacy events: %v", err)
	}
	if err := FillEventValues(legacy, lev); err != nil {
		t.Errorf("legacy range fill: %v, want silent no-op", err)
	}
	for i, ev := range lev {
		if len(ev.Value) != 0 {
			t.Errorf("legacy event %d got value bytes: %x", i, ev.Value)
		}
	}
}
