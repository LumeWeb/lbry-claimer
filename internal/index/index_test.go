package index

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

// TestCommitmentIdentities pins the strings the index manifest carries. The
// format name is written into every manifest and the domain separators are
// hashed into every view root, so changing one silently invalidates every
// index already built.
func TestCommitmentIdentities(t *testing.T) {
	if Format != "lbry-index/views/1" {
		t.Errorf("Format = %q, want lbry-index/views/1", Format)
	}
	domains := map[string]string{"name": nameDomain, "claim_id": claimIDDomain, "tx": txDomain}
	if domains["name"] == domains["claim_id"] || domains["name"] == domains["tx"] || domains["claim_id"] == domains["tx"] {
		t.Error("view domain separators collide")
	}
	for name, d := range domains {
		if !strings.HasPrefix(d, "lbry-index/") {
			t.Errorf("%s domain %q left the project namespace", name, d)
		}
	}
}

// TestDirLayout pins where the index lives relative to the scan output
// directory. The directory name does not parse as a range, so the range walk
// skips it, and the daemon writes through Dir; renaming either would silently
// move every exported index.
func TestDirLayout(t *testing.T) {
	if got := Dir("data"); got != filepath.Join("data", "index") {
		t.Errorf("Dir = %q, want data/index", got)
	}
	if got := ManifestPath("data/index"); got != filepath.Join("data", "index", "manifest.json") {
		t.Errorf("ManifestPath = %q, want manifest.json inside the index directory", got)
	}
}

// sampleEvents covers the three event shapes the views must handle: a claim, a
// resolved spend that shares its outpoint with the claim, and an unresolved
// spend with no claim ID.
func sampleEvents() []chain.Event {
	return []chain.Event{
		{Height: 100, TxID: "tx1", Vout: 0, Op: "claim_name", Name: "alpha", ClaimID: "cid-a", ValueLen: 10, ValueSHA256: "aa", Amount: 100},
		{Height: 101, TxID: "tx2", Vout: 0, Op: "claim_name", Name: "beta", ClaimID: "cid-b", ValueLen: 20, ValueSHA256: "bb", Amount: 200},
		{Height: 102, TxID: "tx1", Vout: 0, Op: "claim_spend", ClaimID: "cid-a", Resolved: true, SpendTxID: "tx3"},
		{Height: 103, TxID: "tx4", Vout: 1, Op: "claim_spend", Resolved: false, SpendTxID: "tx5"},
	}
}

func TestBuildViews(t *testing.T) {
	dir := t.TempDir()
	events := sampleEvents()
	m, err := Build(dir, events)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	if m.Format != Format {
		t.Errorf("manifest format = %q, want %q", m.Format, Format)
	}
	if m.From != 100 || m.To != 103 {
		t.Errorf("manifest coverage = [%d,%d], want [100,103]", m.From, m.To)
	}
	if m.EventCount != 4 {
		t.Errorf("manifest event_count = %d, want 4", m.EventCount)
	}
	if len(m.Views) != 3 {
		t.Fatalf("manifest views = %d, want 3", len(m.Views))
	}
	if got := []string{m.Views[0].ID, m.Views[1].ID, m.Views[2].ID}; !slices.Equal(got, []string{"name", "claim_id", "tx"}) {
		t.Errorf("view ids = %v, want [name claim_id tx]", got)
	}

	// name view: only events that carry a name, ordered by name.
	byName := readView(t, dir, nameFile)
	if len(byName) != 2 {
		t.Fatalf("name view has %d rows, want 2", len(byName))
	}
	if got := []string{byName[0].Name, byName[1].Name}; !slices.Equal(got, []string{"alpha", "beta"}) {
		t.Errorf("name view names = %v, want [alpha beta]", got)
	}

	// claim_id view: only events that carry a claim ID, ordered by claim ID,
	// then by height within a claim ID.
	byClaim := readView(t, dir, claimIDFile)
	if len(byClaim) != 3 {
		t.Fatalf("claim_id view has %d rows, want 3", len(byClaim))
	}
	if got := []string{byClaim[0].ClaimID, byClaim[1].ClaimID, byClaim[2].ClaimID}; !slices.Equal(got, []string{"cid-a", "cid-a", "cid-b"}) {
		t.Errorf("claim_id view claim ids = %v, want [cid-a cid-a cid-b]", got)
	}
	if byClaim[0].Height != 100 || byClaim[1].Height != 102 {
		t.Errorf("cid-a rows ordered by height = [%d,%d], want [100,102]", byClaim[0].Height, byClaim[1].Height)
	}

	// tx view: every event, ordered by outpoint then by height.
	byTx := readView(t, dir, txFile)
	if len(byTx) != 4 {
		t.Fatalf("tx view has %d rows, want 4", len(byTx))
	}
	gotTx := make([]string, len(byTx))
	for i, ev := range byTx {
		gotTx[i] = fmt.Sprintf("%s:%d:%d", ev.TxID, ev.Vout, ev.Height)
	}
	wantTx := []string{"tx1:0:100", "tx1:0:102", "tx2:0:101", "tx4:1:103"}
	if !slices.Equal(gotTx, wantTx) {
		t.Errorf("tx view outpoints = %v, want %v", gotTx, wantTx)
	}

	seen := map[string]bool{}
	for _, v := range m.Views {
		if len(v.Root) != 64 {
			t.Errorf("view %s root %q is not 64 hex chars", v.ID, v.Root)
		}
		if seen[v.Root] {
			t.Errorf("view %s root collides with another view", v.ID)
		}
		seen[v.Root] = true
	}

	raw, err := os.ReadFile(filepath.Join(dir, manifestName))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var onDisk Manifest
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if onDisk.Format != m.Format || onDisk.EventCount != m.EventCount || !slices.Equal(onDisk.Views, m.Views) {
		t.Error("manifest on disk does not match the returned manifest")
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	dir := t.TempDir()
	events := sampleEvents()
	if _, err := Build(dir, events); err != nil {
		t.Fatalf("Build: %v", err)
	}
	first := snapshot(t, dir)
	if _, err := Build(dir, events); err != nil {
		t.Fatalf("second Build: %v", err)
	}
	if second := snapshot(t, dir); !slices.Equal(first, second) {
		t.Error("building the same events twice produced different bytes")
	}
}

// TestBuildRootsAreContentSensitive shows the view roots commit to the event
// bytes: changing one event's content must change every root it appears in.
func TestBuildRootsAreContentSensitive(t *testing.T) {
	base := sampleEvents()
	modified := sampleEvents()
	modified[0].Amount = 999

	dir1 := t.TempDir()
	m1, err := Build(dir1, base)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	dir2 := t.TempDir()
	m2, err := Build(dir2, modified)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	for i := range m1.Views {
		if m1.Views[i].Root == m2.Views[i].Root {
			t.Errorf("view %s root did not change when the event content changed", m1.Views[i].ID)
		}
	}
}

func TestBuildEmpty(t *testing.T) {
	dir := t.TempDir()
	m, err := Build(dir, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if m.EventCount != 0 || m.From != 0 || m.To != 0 {
		t.Errorf("empty manifest = %+v, want zero coverage", m)
	}
	for _, v := range m.Views {
		if v.Count != 0 {
			t.Errorf("view %s count = %d, want 0", v.ID, v.Count)
		}
		data, err := os.ReadFile(filepath.Join(dir, v.File))
		if err != nil {
			t.Fatalf("read %s: %v", v.File, err)
		}
		if len(data) != 0 {
			t.Errorf("view %s file is not empty", v.ID)
		}
	}
}

func readView(t *testing.T, dir, file string) []chain.Event {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	var out []chain.Event
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		var ev chain.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal %s line %q: %v", file, line, err)
		}
		out = append(out, ev)
	}
	return out
}

func snapshot(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	var out []string
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		out = append(out, e.Name()+"="+string(data))
	}
	slices.Sort(out)
	return out
}
