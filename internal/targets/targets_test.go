package targets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBodyFormIsExactlyOne(t *testing.T) {
	cases := []struct {
		body Body
		want bodyKind
	}{
		{CopyFrom("ranges/00000000-00000099/values.bin"), bodyArtifact},
		{Raw([]byte(`{"count":0}`)), bodyRaw},
		{Symlink("00008.jsonl"), bodySymlink},
	}
	for _, tc := range cases {
		kind, ok := tc.body.Form()
		if !ok || kind != tc.want {
			t.Fatalf("Form() = %v, %v; want %v", kind, ok, tc.want)
		}
	}
	if _, ok := (Body{}).Form(); ok {
		t.Fatal("zero Body reported a valid form")
	}
}

func TestRawCopiesItsInput(t *testing.T) {
	src := []byte("committed bytes")
	body := Raw(src)
	src[0] = 'X'
	kind, _ := body.Form()
	if kind != bodyRaw {
		t.Fatalf("form = %v", kind)
	}
	if string(body.data) != "committed bytes" {
		t.Fatalf("body mutated with caller slice: %q", body.data)
	}
}

func TestFileLedgerRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "dir-0", "shipped.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}

	l, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if l.Shipped("abc") {
		t.Fatal("empty ledger shipped a digest")
	}
	for _, d := range []string{"abc", "def"} {
		if err := l.Record(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Record("abc"); err != nil {
		t.Fatalf("recording a shipped digest failed: %v", err)
	}

	reloaded, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"abc", "def"} {
		if !reloaded.Shipped(d) {
			t.Fatalf("reload lost digest %s", d)
		}
	}
	if reloaded.Shipped("nope") {
		t.Fatal("reload shipped an unknown digest")
	}

	missing, err := OpenLedger(filepath.Join(dir, "absent.jsonl"))
	if err != nil {
		t.Fatalf("missing ledger failed: %v", err)
	}
	if missing.Shipped("abc") {
		t.Fatal("missing ledger shipped a digest")
	}
}

func TestFileLedgerLeavesNoTempOnSuccess(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shipped.jsonl")
	l, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Record("abc"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temp file survived: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "{\"digest\":\"abc\"}\n" {
		t.Fatalf("ledger content = %q", data)
	}
}

// TestFileLedgerRecordsAfterDirRemoval asserts a record survives its parent
// directory being removed between load and append: O_CREATE alone cannot fix
// that, and without the MkdirAll in Record every later append fails ENOENT.
func TestFileLedgerRecordsAfterDirRemoval(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "shipped.jsonl")
	l, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if err := l.Record("deadbeef"); err != nil {
		t.Fatalf("record after dir removal: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "deadbeef") {
		t.Fatalf("ledger content = %q", body)
	}
}

func TestFileLedgerAppendsWithoutRewriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shipped.jsonl")
	l, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"a", "a", "b"} {
		if err := l.Record(d); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("ledger lines = %d, want 2: %q", len(lines), data)
	}
	reloaded, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.Shipped("a") || !reloaded.Shipped("b") {
		t.Fatalf("reloaded ledger lost digests: %v", reloaded.Shipped("a"))
	}
	if err := os.WriteFile(path, append(data, []byte("{torn\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	withTorn, err := OpenLedger(path)
	if err != nil {
		t.Fatalf("torn line rejected the ledger: %v", err)
	}
	if !withTorn.Shipped("a") {
		t.Fatal("torn line lost earlier digests")
	}
}

func TestFileLedgerDropsTornTailOnLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shipped.jsonl")
	good := []byte("{\"digest\":\"a\"}\n")
	torn := []byte("{\"digest\":\"b\"")
	if err := os.WriteFile(path, append(append([]byte{}, good...), torn...), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if !l.Shipped("a") {
		t.Fatal("complete record lost")
	}
	if l.Shipped("b") {
		t.Fatal("torn record loaded as complete")
	}
	if err := l.Record("c"); err != nil {
		t.Fatal(err)
	}
	reloaded, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.Shipped("a") || !reloaded.Shipped("c") {
		t.Fatalf("append after torn tail lost digests: a=%v c=%v", reloaded.Shipped("a"), reloaded.Shipped("c"))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines after append = %d, want 2: %q", len(lines), data)
	}
}
