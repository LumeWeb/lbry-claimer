package trie

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/claimtrie/change"
	"github.com/lbryio/lbcd/claimtrie/node"
	"github.com/lbryio/lbcd/txscript"
	"github.com/lbryio/lbcd/wire"
	"go.lumeweb.com/lbry-claimer/internal/source"
)

// Fixture constants established from the spends testdata: one claim created at
// height 145151 under this name, with its spend inside the fixture window.
const (
	fixtureName  = "ucberkeley-vHUDJ4w4GHg"
	fixtureClaim = "aabf0146c1523b4319ed74f062263225db62e086"
	fixtureFrom  = int64(145151)
	fixtureTo    = int64(145161)
)

func fixtureSource(t *testing.T) source.BlockSource {
	t.Helper()
	src, err := source.NewFixture("../source/testdata/spends")
	if err != nil {
		t.Fatalf("fixture source: %v", err)
	}
	return src
}

func blockTxs(t *testing.T, src source.BlockSource, ctx context.Context, height int64) []*wire.MsgTx {
	t.Helper()
	raw, _, err := src.RawBlockAt(ctx, height)
	if err != nil {
		t.Fatalf("block %d: %v", height, err)
	}
	var block wire.MsgBlock
	if err := block.Deserialize(bytes.NewReader(raw)); err != nil {
		t.Fatalf("deserialize block %d: %v", height, err)
	}
	return block.Transactions
}

func feed(t *testing.T, e *Extractor, src source.BlockSource, ctx context.Context, height int64) []change.Change {
	t.Helper()
	chgs, err := e.ChangesForBlock(blockTxs(t, src, ctx, height))
	if err != nil {
		t.Fatalf("block %d: %v", height, err)
	}
	return chgs
}

// utxoKeys is a sorted, comparable view of the unspent set for exact checks.
func utxoKeys(m map[wire.OutPoint][]byte) []string {
	out := make([]string, 0, len(m))
	for op := range m {
		out = append(out, fmt.Sprintf("%s:%d", op.Hash, op.Index))
	}
	slices.Sort(out)
	return out
}

// TestCheckpointRoundTrip saves a checkpoint and reloads it: Checkpoint
// dropped Touched and gained TrieHeight, so the assertions follow the new
// fields. The checkpoint path comes from CheckpointPath, not a hardcoded name.
func TestCheckpointRoundTrip(t *testing.T) {
	op := wire.OutPoint{Hash: chainhash.Hash{1, 2, 3}, Index: 7}
	ex := NewExtractor()
	ex.LoadUTXOs(map[wire.OutPoint][]byte{op: []byte("claim script")})
	path := CheckpointPath(t.TempDir())
	cp := Checkpoint{
		Height:     1234,
		TrieHeight: 56,
		Hash:       "abc",
		UTXOs:      ex.ExportUTXOs(),
	}
	if err := SaveCheckpoint(path, cp); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Height != cp.Height || got.TrieHeight != cp.TrieHeight || got.Hash != cp.Hash {
		t.Fatalf("bad checkpoint: %+v", got)
	}
	if len(got.UTXOs) != 1 || !bytes.Equal(got.UTXOs[op], []byte("claim script")) {
		t.Fatalf("utxo mismatch: %v", got.UTXOs)
	}
	ex2 := NewExtractor()
	ex2.LoadUTXOs(got.UTXOs)
	if ex2.UTXOCount() != 1 {
		t.Fatalf("utxo count = %d, want 1", ex2.UTXOCount())
	}
}

// TestRollbackRestoresUnspentOutputs feeds the spends fixture twice: once with
// a rollback window over the whole range, once committed. The rolled-back run
// must leave the unspent set exactly as it was — spends consume outputs and
// updates add them, so a no-op Rollback would change the set even when counts
// happen to match. The committed run must surface the fixture's spends.
func TestRollbackRestoresUnspentOutputs(t *testing.T) {
	src := fixtureSource(t)
	ctx := context.Background()

	ext := NewExtractor()
	feed(t, ext, src, ctx, fixtureFrom)
	base := utxoKeys(ext.ExportUTXOs())
	if len(base) == 0 {
		t.Fatal("create block registered no claim outputs")
	}

	ext.Begin()
	for h := fixtureFrom + 1; h <= fixtureTo; h++ {
		feed(t, ext, src, ctx, h)
	}
	ext.Rollback()
	if got := utxoKeys(ext.ExportUTXOs()); !slices.Equal(got, base) {
		t.Fatalf("after rollback unspent set = %v, want %v", got, base)
	}

	ext2 := NewExtractor()
	ext2.Begin()
	feed(t, ext2, src, ctx, fixtureFrom)
	spends := 0
	for h := fixtureFrom + 1; h <= fixtureTo; h++ {
		for _, chg := range feed(t, ext2, src, ctx, h) {
			if chg.Type == change.SpendClaim {
				spends++
			}
		}
	}
	if spends != 4 {
		// The fixture carries four resolved spends; each must surface exactly
		// one SpendClaim change here.
		t.Fatalf("spend changes = %d, want 4", spends)
	}
}

// TestTrieFollowsFixtureSpends feeds the whole spends fixture window through
// the trie and reads the name's node back. Heights inside lbcd's trie are
// relative to the append counter, not chain heights: an eleven-block window
// numbers 1..11 here. They align with chain heights only when the scan runs
// from genesis, which is the daemon's cold-start path.
func TestTrieFollowsFixtureSpends(t *testing.T) {
	src := fixtureSource(t)
	ctx := context.Background()

	ct, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open trie: %v", err)
	}
	defer ct.Close()

	ext := NewExtractor()
	ext.Begin()
	for h := fixtureFrom; h <= fixtureTo; h++ {
		chgs := feed(t, ext, src, ctx, h)
		if err := Apply(ct, chgs); err != nil {
			t.Fatalf("apply block %d: %v", h, err)
		}
		if err := ct.AppendBlock(false); err != nil {
			t.Fatalf("append block %d: %v", h, err)
		}
	}
	if ct.Height() != int32(fixtureTo-fixtureFrom+1) {
		t.Fatalf("trie height = %d, want %d", ct.Height(), fixtureTo-fixtureFrom+1)
	}

	tn, err := ct.NodeAt(int32(fixtureTo), []byte(fixtureName))
	if err != nil {
		t.Fatalf("NodeAt: %v", err)
	}
	if tn == nil {
		t.Fatal("no trie node for the fixture name")
	}

	found := false
	for _, c := range tn.Claims {
		t.Logf("claim %s amount=%d status=%d activeAt=%d visibleAt=%d outpoint=%s:%d",
			c.ClaimID, c.Amount, c.Status, c.ActiveAt, c.VisibleAt, c.OutPoint.Hash, c.OutPoint.Index)
		if c.ClaimID.String() == fixtureClaim {
			found = true
			// Measured: the fixture claim carries 100000000 units.
			if c.Amount != 100000000 {
				t.Fatalf("fixture claim amount = %d, want 100000000", c.Amount)
			}
		}
	}
	if !found {
		t.Fatalf("fixture claim %s not present in node claims", fixtureClaim)
	}
	// Measured: the claim wins the name and stays activated through the window
	// end; takenOverAt=1 and activeAt=11 are append-counter heights.
	if tn.BestClaim == nil || tn.BestClaim.ClaimID.String() != fixtureClaim {
		t.Fatalf("best claim = %v, want %s", tn.BestClaim, fixtureClaim)
	}
	if tn.BestClaim.Status != node.Activated {
		t.Fatalf("best claim status = %d, want Activated (%d)", tn.BestClaim.Status, node.Activated)
	}
	if !tn.HasActiveBestClaim() {
		t.Fatal("HasActiveBestClaim = false, want true")
	}
	t.Logf("takenOverAt=%d", tn.TakenOverAt)
}

// TestChangesForBlockSkipsMalformedClaimScript pins the skip for a claim-
// prefixed output that cannot be parsed: the script here is the claim opcode
// with nothing after it. The event log counts such outputs as malformed and
// keeps going; failing the block instead would wedge the daemon at a height
// whose range already verified.
func TestChangesForBlockSkipsMalformedClaimScript(t *testing.T) {
	script := []byte{txscript.OP_CLAIMNAME}
	// Pin the fixture's property: it must fail parsing as something other
	// than ErrNotClaimScript, or the skip would not be what is exercised.
	if _, perr := txscript.ExtractClaimScript(script); perr == nil ||
		txscript.IsErrorCode(perr, txscript.ErrNotClaimScript) {
		t.Fatalf("fixture script error = %v; want a parse failure", perr)
	}
	tx := &wire.MsgTx{
		TxIn:  []*wire.TxIn{{PreviousOutPoint: wire.OutPoint{Index: 0}}},
		TxOut: []*wire.TxOut{{Value: 1, PkScript: script}},
	}
	ext := NewExtractor()
	changes, err := ext.ChangesForBlock([]*wire.MsgTx{tx})
	if err != nil {
		t.Fatalf("ChangesForBlock: %v", err)
	}
	if len(changes) != 0 {
		t.Fatalf("changes = %d, want 0", len(changes))
	}
	if ext.UTXOCount() != 0 {
		t.Fatalf("utxos = %d, want 0", ext.UTXOCount())
	}
}

// TestExtractorUndoModes pins the contract the daemon relies on: a recording
// extractor restores spent outputs on rollback (the scan retry path depends on
// it), and the rebuild extractor does not record at all (a full-chain replay
// must not accumulate undo entries). openTrie swaps between them after a
// rebuild; this test is what makes the swap safe to reason about.
func TestExtractorUndoModes(t *testing.T) {
	// Harvest a real claim outpoint and script from the fixture: the spend
	// path only accepts scripts that parsed when they were stored, so a
	// hand-built script would violate the extractor's own invariant.
	src := fixtureSource(t)
	ctx := context.Background()
	scratch := NewExtractor()
	feed(t, scratch, src, ctx, fixtureFrom)
	utxos := scratch.ExportUTXOs()
	if len(utxos) == 0 {
		t.Fatal("fixture create block registered no claim outputs")
	}
	var op wire.OutPoint
	var script []byte
	for o, s := range utxos {
		op, script = o, s
		break
	}

	tx := &wire.MsgTx{
		TxIn:  []*wire.TxIn{{PreviousOutPoint: op}},
		TxOut: []*wire.TxOut{{Value: 1, PkScript: []byte{txscript.OP_RETURN}}},
	}

	for _, tc := range []struct {
		name         string
		ext          *Extractor
		wantRestored int
	}{
		{"recording", NewExtractor(), 1},
		{"rebuild", ForRebuild(), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.ext.LoadUTXOs(map[wire.OutPoint][]byte{op: script})
			if _, err := tc.ext.ChangesForBlock([]*wire.MsgTx{tx}); err != nil {
				t.Fatalf("ChangesForBlock: %v", err)
			}
			if tc.ext.UTXOCount() != 0 {
				t.Fatalf("utxos after spend = %d, want 0", tc.ext.UTXOCount())
			}
			tc.ext.Rollback()
			if got := tc.ext.UTXOCount(); got != tc.wantRestored {
				t.Fatalf("utxos after rollback = %d, want %d", got, tc.wantRestored)
			}
		})
	}
}

// TestCommitmentIdentities pins the strings the winners manifest carries. The
// format name is written into every manifest and the domain separator is
// hashed into its root, so changing one silently invalidates every winners
// file already written.
func TestCommitmentIdentities(t *testing.T) {
	if WinnersFormat != "lbry-winners/1" {
		t.Errorf("WinnersFormat = %q, want lbry-winners/1", WinnersFormat)
	}
	if winnersDomain != "lbry-winners/rows/1\n" {
		t.Errorf("winnersDomain = %q, want lbry-winners/rows/1\\n", winnersDomain)
	}
	if !strings.HasPrefix(winnersDomain, "lbry-winners/") {
		t.Errorf("winners domain %q left the project namespace", winnersDomain)
	}
}

// TestWriteWinnersRoundTrip pins that a written winners file loads back with
// the same rows sorted by name, and that its manifest binds the file to the
// checkpoint state it was derived from. The tampering step proves the root
// check actually fires: flipping one byte of the file makes LoadWinners fail
// instead of returning silently altered rows.
func TestWriteWinnersRoundTrip(t *testing.T) {
	dir := t.TempDir()
	winners := map[string]Winner{
		"beta":  {Name: "beta", ClaimID: "b", TxID: "2", Vout: 1, Amount: 20},
		"alpha": {Name: "alpha", ClaimID: "a", TxID: "1", Vout: 0, Amount: 10},
	}
	m, err := WriteWinners(dir, winners, 100, 5, "tiphash")
	if err != nil {
		t.Fatalf("WriteWinners: %v", err)
	}
	if m.Format != WinnersFormat || m.Height != 100 || m.TrieHeight != 5 || m.TipHash != "tiphash" || m.Count != 2 || m.Root == "" {
		t.Fatalf("manifest = %+v", *m)
	}

	// Exported files are world-readable, matching scan's and index's writers.
	for _, p := range []string{WinnersPath(dir), WinnersManifestPath(dir)} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o644 {
			t.Errorf("%s mode = %v, want 0644", p, fi.Mode().Perm())
		}
	}

	got, gm, err := LoadWinners(dir)
	if err != nil {
		t.Fatalf("LoadWinners: %v", err)
	}
	if len(got) != 2 || got["alpha"].Amount != 10 || got["beta"].ClaimID != "b" {
		t.Fatalf("loaded winners = %+v", got)
	}
	if *gm != *m {
		t.Fatalf("reloaded manifest = %+v, want %+v", *gm, *m)
	}

	// Sorted order on disk: alpha's row precedes beta's.
	data, err := os.ReadFile(WinnersPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], `{"name":"alpha"`) {
		t.Fatalf("winners file lines = %q", lines)
	}

	// Tamper: flip one byte inside alpha's amount and require the root check to
	// reject the file.
	tampered := []byte(strings.Replace(string(data), `"amount":10`, `"amount":11`, 1))
	if string(tampered) == string(data) {
		t.Fatal("tamper did not change the file")
	}
	if err := os.WriteFile(WinnersPath(dir), tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadWinners(dir); err == nil {
		t.Fatal("LoadWinners accepted a tampered winners file")
	}
}
