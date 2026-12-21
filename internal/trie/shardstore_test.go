package trie

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestShardSlotDeterministic pins that every view's placement is stable and in
// range, through the one shared slot function. Placement keys on the view's
// domain plus the row key; each domain differs from every other's, so the views
// place their keys independently. Every domain is pinned by
// TestCommitmentIdentities -- changing one moves every key to a different slot.
func TestShardSlotDeterministic(t *testing.T) {
	views := []struct {
		name   string
		domain string
		bits   int
	}{
		{"winners", winnersShardDomain, shardBits},
		{"entities", entitiesShardDomain, entityShardBits},
		{"content", contentShardDomain, contentShardBits},
		{"token", tokenShardDomain, tokenShardBits},
	}
	for _, v := range views {
		first := shardSlot(v.domain, "hello world", v.bits)
		second := shardSlot(v.domain, "hello world", v.bits)
		if first != second {
			t.Errorf("%s: shardSlot unstable: %d then %d", v.name, first, second)
		}
		if first < 0 || first >= 1<<v.bits {
			t.Errorf("%s: shardSlot %d outside [0, %d)", v.name, first, 1<<v.bits)
		}
	}
}

// TestShardFileNameAndParse pins the shared slot-file naming contract every
// view derives from its layout: the slot zero-padded to the width of the
// layout's largest slot index. The literals below are the contract itself --
// 4,096 slots name four digits, 16,384 and 65,536 name five -- so a change to
// the shape fails here rather than silently renaming every file on disk.
func TestShardFileNameAndParse(t *testing.T) {
	if got := shardFileName(shardBits, 42); got != "0042.jsonl" {
		t.Errorf("shardFileName(4096 slots, 42) = %q, want 0042.jsonl", got)
	}
	if got := shardFileName(entityShardBits, 42); got != "00042.jsonl" {
		t.Errorf("shardFileName(16384 slots, 42) = %q, want 00042.jsonl", got)
	}
	if got := shardFileName(tokenShardBits, 65535); got != "65535.jsonl" {
		t.Errorf("shardFileName(65536 slots, 65535) = %q, want 65535.jsonl", got)
	}

	if slot, ok := parseShardFileName("0042.jsonl", shardBits); !ok || slot != 42 {
		t.Errorf("parseShardFileName(0042.jsonl, 4096 slots) = (%d, %t), want (42, true)", slot, ok)
	}
	if slot, ok := parseShardFileName("00042.jsonl", entityShardBits); !ok || slot != 42 {
		t.Errorf("parseShardFileName(00042.jsonl, 16384 slots) = (%d, %t), want (42, true)", slot, ok)
	}

	// A name from another layout is never matched: the digit width belongs to
	// the layout that produced it.
	if _, ok := parseShardFileName("00042.jsonl", shardBits); ok {
		t.Error("parseShardFileName accepted a five-digit name under a four-digit layout")
	}
	if _, ok := parseShardFileName("0042.jsonl", entityShardBits); ok {
		t.Error("parseShardFileName accepted a four-digit name under a five-digit layout")
	}

	// Out-of-range slots and anything that is not the exact shape are rejected,
	// so temporary files and foreign names in the directory are never matched.
	for _, name := range []string{"4096.jsonl", "16384.jsonl", "abc.jsonl", ".jsonl", "0042.txt", "00a2.jsonl", ""} {
		if _, ok := parseShardFileName(name, shardBits); ok {
			t.Errorf("parseShardFileName(%q) accepted a name it should reject", name)
		}
	}
}

// slotProbe is an inert row type for exercising the slot-file primitives
// without going through any view's write path.
type slotProbe struct {
	Key string `json:"key"`
	N   int    `json:"n"`
}

var slotProbeView = shardView{viewName: "probe", noun: "probe", rowLabel: "probe row"}

// TestRenderAndReadSlotFile pins the self-describing slot file every view now
// writes: a header line carrying the row count and the body's sha256, then the
// rows. The reader verifies the body against that header, so a tampered file is
// never trusted, and each rejection path names its own failure.
func TestRenderAndReadSlotFile(t *testing.T) {
	rows := []slotProbe{{Key: "alpha", N: 1}, {Key: "beta", N: 2}}
	data, sha, err := renderSlotFile(slotProbeView, rows, func(r slotProbe) string { return r.Key })
	if err != nil {
		t.Fatalf("renderSlotFile: %v", err)
	}

	split := bytes.IndexByte(data, '\n')
	if split < 0 {
		t.Fatal("rendered file has no header line")
	}
	var header slotHeader
	if err := json.Unmarshal(data[:split], &header); err != nil {
		t.Fatalf("decode header: %v", err)
	}
	if header.Count != len(rows) || header.SHA256 != sha {
		t.Errorf("header = %+v, want count %d sha %s", header, len(rows), sha)
	}

	got, err := readSlotRows[slotProbe](slotProbeView, "00001.jsonl", data)
	if err != nil {
		t.Fatalf("readSlotRows: %v", err)
	}
	if len(got) != len(rows) || got[0] != rows[0] || got[1] != rows[1] {
		t.Errorf("rows = %+v, want %+v", got, rows)
	}

	// A tampered body byte fails the header's sha256: flip the trailing newline.
	tampered := append([]byte(nil), data...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := readSlotRows[slotProbe](slotProbeView, "00001.jsonl", tampered); err == nil || !bytes.Contains([]byte(err.Error()), []byte("hashes to")) {
		t.Errorf("tampered body: err = %v, want a hashes-to failure", err)
	}

	// A file with no header line is never trusted.
	if _, err := readSlotRows[slotProbe](slotProbeView, "00001.jsonl", []byte("no newline here")); err == nil || !bytes.Contains([]byte(err.Error()), []byte("has no self-descriptor line")) {
		t.Errorf("headerless file: err = %v, want a missing-descriptor failure", err)
	}

	// A malformed header line is never trusted.
	if _, err := readSlotRows[slotProbe](slotProbeView, "00001.jsonl", append([]byte("notjson\n"), data[split+1:]...)); err == nil || !bytes.Contains([]byte(err.Error()), []byte("decode probe shard 00001.jsonl header")) {
		t.Errorf("malformed header: err = %v, want a decode failure", err)
	}

	// A body whose row count disagrees with the header is never trusted.
	badHeader, err := json.Marshal(slotHeader{Count: len(rows) + 1, SHA256: sha})
	if err != nil {
		t.Fatalf("marshal bad header: %v", err)
	}
	mismatched := append(append([]byte(nil), badHeader...), '\n')
	mismatched = append(mismatched, data[split+1:]...)
	if _, err := readSlotRows[slotProbe](slotProbeView, "00001.jsonl", mismatched); err == nil || !bytes.Contains([]byte(err.Error()), []byte("holds 2 rows, its header says 3")) {
		t.Errorf("count mismatch: err = %v, want a row-count failure", err)
	}
}

// TestLoadShardState pins that the writer-side state file is only trusted when
// it parses and every slot it names fits this layout; anything else reads as
// nothing usable, which costs one full rewrite of the shard set.
func TestLoadShardState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")

	if got := loadShardState(path, 14); got != nil {
		t.Errorf("missing state file: got %v, want nil", got)
	}
	if err := os.WriteFile(path, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := loadShardState(path, 14); got != nil {
		t.Errorf("malformed state file: got %v, want nil", got)
	}
	if err := os.WriteFile(path, []byte(`{"42":"abc","16383":"def"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	got := loadShardState(path, 14)
	if len(got) != 2 || got[42] != "abc" || got[16383] != "def" {
		t.Errorf("state file: got %v, want {42:abc, 16383:def}", got)
	}
	if err := os.WriteFile(path, []byte(`{"16384":"abc"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := loadShardState(path, 14); got != nil {
		t.Errorf("out-of-range slot: got %v, want nil", got)
	}
}
