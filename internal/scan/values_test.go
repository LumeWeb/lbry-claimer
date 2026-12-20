package scan

import (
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
		var valued, ok, unsupported int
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
		t.Logf("%s fixture: %d valued, %d ok, %d unsupported-version",
			fx.label, valued, ok, unsupported)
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
