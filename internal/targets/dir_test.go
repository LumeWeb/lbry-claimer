package targets

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func testStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	rangeDir := filepath.Join(dir, "00000000-00000099")
	if err := os.MkdirAll(filepath.Join(rangeDir, "trie", "token-shards"), 0o755); err != nil {
		t.Fatal(err)
	}
	values := []byte("raw claim values\n")
	if err := os.WriteFile(filepath.Join(rangeDir, "values.bin"), values, 0o644); err != nil {
		t.Fatal(err)
	}
	slot := []byte("{\"count\":1}\n{\"token\":\"mgtale battles\"}\n")
	if err := os.WriteFile(filepath.Join(rangeDir, "trie", "token-shards", "00008.jsonl"), slot, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func testBatch(store string) Batch {
	return Batch{
		Height:  1,
		To:      100,
		TipHash: "abc",
		Digest:  "digest-1",
		Artifacts: []Artifact{
			{Kind: KindRangeFile, RelPath: "00000000-00000099/values.bin", Digest: "v1", Size: 16},
			{Kind: KindShardSlot, RelPath: "00000000-00000099/trie/token-shards/00008.jsonl", Digest: "s1", Size: 40},
		},
	}
}

func TestDirPlanMirrorsStorePaths(t *testing.T) {
	store := testStore(t)
	target := NewDir("mirror-0", store, t.TempDir())
	objects, err := target.Plan(testBatch(store))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"00000000-00000099/values.bin",
		"00000000-00000099/trie/token-shards/00008.jsonl",
	}
	if len(objects) != len(want) {
		t.Fatalf("objects = %d, want %d", len(objects), len(want))
	}
	for i, obj := range objects {
		if obj.Name != want[i] {
			t.Fatalf("object %d name = %q, want %q", i, obj.Name, want[i])
		}
		kind, ok := obj.Body.Form()
		if !ok || kind != bodyArtifact {
			t.Fatalf("object %d form = %v %v", i, kind, ok)
		}
	}
}

func TestDirShipWritesByteIdenticalFiles(t *testing.T) {
	store := testStore(t)
	dest := t.TempDir()
	target := NewDir("mirror-0", store, dest)
	if err := target.Setup(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	batch := testBatch(store)
	objects, err := target.Plan(batch)
	if err != nil {
		t.Fatal(err)
	}
	ledgerPath := filepath.Join(t.TempDir(), "shipped.jsonl")
	ledger, err := OpenLedger(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Ship(context.Background(), batch, objects, ledger); err != nil {
		t.Fatal(err)
	}
	for _, obj := range objects {
		got, err := os.ReadFile(filepath.Join(dest, obj.Name))
		if err != nil {
			t.Fatalf("shipped file missing: %v", err)
		}
		want, err := os.ReadFile(filepath.Join(store, obj.Name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatalf("%s content differs: %q vs %q", obj.Name, got, want)
		}
	}
	if !ledger.Shipped(batch.Digest) {
		t.Fatal("ledger did not record the shipped digest")
	}
}

func TestDirShipSkipsRecordedDigest(t *testing.T) {
	store := testStore(t)
	dest := t.TempDir()
	target := NewDir("mirror-0", store, dest)
	batch := testBatch(store)
	objects, err := target.Plan(batch)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := OpenLedger(filepath.Join(t.TempDir(), "shipped.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.Record(batch.Digest); err != nil {
		t.Fatal(err)
	}
	values := filepath.Join(dest, "00000000-00000099", "values.bin")
	if err := os.MkdirAll(filepath.Dir(values), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(values, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := target.Ship(context.Background(), batch, objects, ledger); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(values)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "tampered" {
		t.Fatalf("recorded digest re-shipped and overwrote: %q", got)
	}
}

func TestDirShipRestoresOverwrittenFiles(t *testing.T) {
	store := testStore(t)
	dest := t.TempDir()
	target := NewDir("mirror-0", store, dest)
	batch := testBatch(store)
	objects, err := target.Plan(batch)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := OpenLedger(filepath.Join(t.TempDir(), "shipped.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Ship(context.Background(), batch, objects, fresh); err != nil {
		t.Fatal(err)
	}
	values := filepath.Join(dest, "00000000-00000099", "values.bin")
	if err := os.WriteFile(values, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	second, err := OpenLedger(filepath.Join(t.TempDir(), "shipped2.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Ship(context.Background(), batch, objects, second); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(values)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join(store, "00000000-00000099", "values.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("re-ship did not restore: %q vs %q", got, want)
	}
}

func TestDirSetupRefusesUnconfigured(t *testing.T) {
	target := NewDir("mirror-0", "", t.TempDir())
	if err := target.Setup(context.Background(), nil); err == nil {
		t.Fatal("expected unconfigured error")
	}
	var targetErr *TargetError
	if err := target.Setup(context.Background(), nil); !asTargetError(err, &targetErr) {
		t.Fatalf("error type = %T", err)
	}
}

func asTargetError(err error, out **TargetError) bool {
	if e, ok := err.(*TargetError); ok {
		*out = e
		return true
	}
	return false
}

// TestNewDirResolvesRelativeStoreDir asserts a relative store dir becomes an
// absolute one at construction, so symlink bodies never resolve against the
// mirror directory.
func TestNewDirResolvesRelativeStoreDir(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(wd) }()
	target := NewDir("rel", "store", t.TempDir())
	if !filepath.IsAbs(target.storeDir) {
		t.Fatalf("store dir stayed relative: %s", target.storeDir)
	}
	want, err := filepath.Abs("store")
	if err != nil {
		t.Fatal(err)
	}
	if target.storeDir != want {
		t.Fatalf("store dir = %s, want %s", target.storeDir, want)
	}
}
