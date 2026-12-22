package targets

import (
	"os"
	"path/filepath"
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
