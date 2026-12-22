package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/config"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.uber.org/zap"
)

// TestShipRangeMirrorsCommittedFiles ships one committed range to a dir target
// and checks the mirror holds the bytes and the ledger sits outside the store.
func TestShipRangeMirrorsCommittedFiles(t *testing.T) {
	store := t.TempDir()
	dest := t.TempDir()
	state := t.TempDir()

	cfg := config.Default()
	cfg.Store.Dir = store
	cfg.State = config.StateConfig{Dir: state}
	cfg.Targets = []config.TargetConfig{{Type: "dir", Name: "mirror", Dir: dest}}

	r := &Runner{cfg: cfg, log: zap.NewNop()}
	r.targets, _ = BuildTargets(cfg)

	from, to := int64(0), int64(99)
	dir := scan.RangeDir(store, from, to)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("raw values\n")
	if err := os.WriteFile(filepath.Join(dir, "values.bin"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := r.shipRange(context.Background(), from, to, "tiphash"); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(filepath.Join(dest, scan.RangeDirName(from, to), "values.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(body) {
		t.Fatalf("mirrored bytes = %q, want %q", got, body)
	}

	ledgerDir := filepath.Join(state, "mirror")
	entries, err := os.ReadDir(ledgerDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "shipped.jsonl" {
		t.Fatalf("ledger dir = %v", entries)
	}
	line, err := os.ReadFile(filepath.Join(ledgerDir, "shipped.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(line) == 0 {
		t.Fatal("ledger recorded nothing")
	}
}

// TestShipRangeWithoutTargetsIsNoop keeps shipping optional: a config with no
// targets ships nothing and touches neither the mirror nor any state.
func TestShipRangeWithoutTargetsIsNoop(t *testing.T) {
	store := t.TempDir()
	cfg := config.Default()
	cfg.Store.Dir = store
	r := &Runner{cfg: cfg, log: zap.NewNop()}
	if err := r.shipRange(context.Background(), 0, 99, "tiphash"); err != nil {
		t.Fatal(err)
	}
}
