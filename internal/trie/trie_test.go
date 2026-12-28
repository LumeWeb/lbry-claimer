package trie

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/claimtrie"
	"github.com/lbryio/lbcd/claimtrie/change"
	"github.com/lbryio/lbcd/claimtrie/config"
	"github.com/lbryio/lbcd/claimtrie/node"
	"github.com/lbryio/lbcd/txscript"
	"github.com/lbryio/lbcd/wire"
	"go.lumeweb.com/lbry-claimer/internal/chain"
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

// TestCommitmentIdentities pins the strings every derived view's manifests
// carry. The format name is written into every manifest and the domain
// separators are hashed into roots or slot placement, so changing one silently
// invalidates every file already written.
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
	if EntitiesFormat != "lbry-entities/1" {
		t.Errorf("EntitiesFormat = %q, want lbry-entities/1", EntitiesFormat)
	}
	if entitiesDomain != "lbry-entities/rows/1\n" {
		t.Errorf("entitiesDomain = %q, want lbry-entities/rows/1\\n", entitiesDomain)
	}
	if !strings.HasPrefix(entitiesDomain, "lbry-entities/") {
		t.Errorf("entities domain %q left the project namespace", entitiesDomain)
	}
	if WinnersShardsFormat != "lbry-winners-shards/1" {
		t.Errorf("WinnersShardsFormat = %q, want lbry-winners-shards/1", WinnersShardsFormat)
	}
	if winnersShardDomain != "lbry-winners/shards/1\n" {
		t.Errorf("winnersShardDomain = %q, want lbry-winners/shards/1\\n", winnersShardDomain)
	}
	if !strings.HasPrefix(winnersShardDomain, "lbry-winners/") {
		t.Errorf("winners shards domain %q left the project namespace", winnersShardDomain)
	}
	if EntityShardsFormat != "lbry-entities-shards/1" {
		t.Errorf("EntityShardsFormat = %q, want lbry-entities-shards/1", EntityShardsFormat)
	}
	if entitiesShardDomain != "lbry-entities/shards/1\n" {
		t.Errorf("entitiesShardDomain = %q, want lbry-entities/shards/1\\n", entitiesShardDomain)
	}
	if !strings.HasPrefix(entitiesShardDomain, "lbry-entities/") {
		t.Errorf("entity shards domain %q left the project namespace", entitiesShardDomain)
	}
	if ContentShardsFormat != "lbry-content-shards/1" {
		t.Errorf("ContentShardsFormat = %q, want lbry-content-shards/1", ContentShardsFormat)
	}
	if contentShardDomain != "lbry-content/shards/1\n" {
		t.Errorf("contentShardDomain = %q, want lbry-content/shards/1\\n", contentShardDomain)
	}
	if !strings.HasPrefix(contentShardDomain, "lbry-content/") {
		t.Errorf("content shards domain %q left the project namespace", contentShardDomain)
	}
	if TokenShardsFormat != "lbry-token-shards/1" {
		t.Errorf("TokenShardsFormat = %q, want lbry-token-shards/1", TokenShardsFormat)
	}
	if tokenShardDomain != "lbry-token/shards/1\n" {
		t.Errorf("tokenShardDomain = %q, want lbry-token/shards/1\n", tokenShardDomain)
	}
	if !strings.HasPrefix(tokenShardDomain, "lbry-token/") {
		t.Errorf("token shards domain %q left the project namespace", tokenShardDomain)
	}
	if ChannelShardsFormat != "lbry-channel-shards/1" {
		t.Errorf("ChannelShardsFormat = %q, want lbry-channel-shards/1", ChannelShardsFormat)
	}
	if channelShardDomain != "lbry-channel/shards/1\n" {
		t.Errorf("channelShardDomain = %q, want lbry-channel/shards/1\n", channelShardDomain)
	}
	if !strings.HasPrefix(channelShardDomain, "lbry-channel/") {
		t.Errorf("channel shards domain %q left the project namespace", channelShardDomain)
	}
	if UriShardsFormat != "lbry-uri-shards/1" {
		t.Errorf("UriShardsFormat = %q, want lbry-uri-shards/1", UriShardsFormat)
	}
	if uriShardDomain != "lbry-uri/shards/1\n" {
		t.Errorf("uriShardDomain = %q, want lbry-uri/shards/1\n", uriShardDomain)
	}
	if !strings.HasPrefix(uriShardDomain, "lbry-uri/") {
		t.Errorf("uri shards domain %q left the project namespace", uriShardDomain)
	}
	// The name directory has no placement domain -- its layout is the global sort order
	// its manifest records -- so only its format is pinned here.
	if NameShardsFormat != "lbry-name-shards/1" {
		t.Errorf("NameShardsFormat = %q, want lbry-name-shards/1", NameShardsFormat)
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

// TestWriteEntitiesGroupsByClaimID pins that WriteEntities groups event rows
// into one row per name with claims grouped by claim id, and that the manifest
// binds the file to the checkpoint state. It exercises every grouping rule at
// once: independent claims under one name, updates joining their claim, spend
// rows attaching by claim id even though their name field is empty, supports
// staying out, unresolved spends and orphans dropping, winner flags landing on
// the matching claim only, and sort order of names, claims, and records.
func TestWriteEntitiesGroupsByClaimID(t *testing.T) {
	dir := t.TempDir()
	events := []chain.Event{
		{Height: 10, TxID: "tx-a1", Vout: 0, Op: "claim_name", Name: "a", ClaimID: "c-a1", Amount: 100},
		{Height: 12, TxID: "tx-a2", Vout: 0, Op: "claim_name", Name: "a", ClaimID: "c-a2", Amount: 200},
		{Height: 14, TxID: "tx-a3", Vout: 0, Op: "update_claim", Name: "a", ClaimID: "c-a1", Amount: 150},
		// A spend row carries no name; it attaches by claim id. Its txid is the
		// spent outpoint's txid, which here equals the create row's txid.
		{Height: 16, TxID: "tx-a1", Vout: 0, Op: "claim_spend", ClaimID: "c-a1", Resolved: true, SpendTxID: "tx-sp"},
		// A support is a bet on the claim, not a record of it.
		{Height: 18, TxID: "tx-s1", Vout: 0, Op: "support_claim", Name: "a", ClaimID: "c-a1", Amount: 5},
		// An unresolved spend carries no claim id and attaches to nothing.
		{Height: 20, TxID: "tx-x", Vout: 1, Op: "claim_spend", Resolved: false, SpendTxID: "tx-sp2"},
		// A spend of a claim this coverage never saw created attaches to nothing.
		{Height: 22, TxID: "tx-orphan", Vout: 0, Op: "claim_spend", ClaimID: "c-orphan", Resolved: true, SpendTxID: "tx-sp3"},
		// name b: one claim, flagged by the winners map.
		{Height: 11, TxID: "tx-b1", Vout: 0, Op: "claim_name", Name: "b", ClaimID: "c-b1", Amount: 50},
	}
	// The winner of name a is its second claim, so the flag must land on c-a2
	// and not on the first-seen claim.
	winners := map[string]Winner{
		"a": {Name: "a", ClaimID: "c-a2"},
		"b": {Name: "b", ClaimID: "c-b1"},
	}
	m, err := WriteEntities(dir, events, winners, 30, 7, "tiphash")
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(EntitiesPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var entities []Entity
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var e Entity
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("decode entity row: %v", err)
		}
		entities = append(entities, e)
	}
	if len(entities) != 2 {
		t.Fatalf("entity rows = %d, want 2:\n%s", len(entities), data)
	}
	if entities[0].Name != "a" || entities[1].Name != "b" {
		t.Fatalf("rows not sorted by name: %q then %q", entities[0].Name, entities[1].Name)
	}

	a := entities[0]
	if len(a.Claims) != 2 {
		t.Fatalf("name a claims = %d, want 2", len(a.Claims))
	}
	c1, c2 := a.Claims[0], a.Claims[1]
	if c1.ClaimID != "c-a1" || c2.ClaimID != "c-a2" {
		t.Fatalf("claims not sorted by claim id: %q then %q", c1.ClaimID, c2.ClaimID)
	}
	if c1.Winner || !c2.Winner {
		t.Errorf("winner flags = c-a1 %v, c-a2 %v; want false then true", c1.Winner, c2.Winner)
	}
	// create, update, and the spend of the create outpoint: three records in
	// height order, the support excluded.
	if len(c1.Records) != 3 {
		t.Fatalf("c-a1 records = %d, want 3", len(c1.Records))
	}
	for i, want := range []struct {
		height int64
		txid   string
		op     string
	}{
		{10, "tx-a1", "claim_name"},
		{14, "tx-a3", "update_claim"},
		{16, "tx-a1", "claim_spend"},
	} {
		r := c1.Records[i]
		if r.Height != want.height || r.TxID != want.txid || r.Op != want.op {
			t.Errorf("record %d = %+v, want height %d txid %s op %s", i, r, want.height, want.txid, want.op)
		}
	}
	if len(c2.Records) != 1 || c2.Records[0].TxID != "tx-a2" {
		t.Fatalf("c-a2 records = %+v, want one tx-a2 row", c2.Records)
	}

	b := entities[1]
	if len(b.Claims) != 1 || !b.Claims[0].Winner || b.Claims[0].ClaimID != "c-b1" {
		t.Fatalf("name b = %+v, want one winning claim c-b1", b)
	}

	// Manifest: binding, counts, and a root that matches the file under the
	// pinned domain.
	if m.Format != EntitiesFormat || m.Height != 30 || m.TrieHeight != 7 || m.TipHash != "tiphash" {
		t.Errorf("manifest = %+v, want format %s height 30 trie height 7 tip tiphash", m, EntitiesFormat)
	}
	if m.NameCount != 2 || m.ClaimCount != 3 {
		t.Errorf("manifest counts = names %d claims %d, want 2 and 3", m.NameCount, m.ClaimCount)
	}
	h := sha256.New()
	h.Write([]byte(entitiesDomain))
	h.Write(data)
	if hex.EncodeToString(h.Sum(nil)) != m.Root {
		t.Errorf("manifest root does not match the file under %q", entitiesDomain)
	}

	info, err := os.Stat(EntitiesPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("entities.jsonl mode = %v, want 0644", info.Mode().Perm())
	}
}

// TestEntitiesBound pins the binding check the daemon reconciles against: a
// freshly written file is bound; a stale triple, a tampered file, or a missing
// manifest is not. The tampering step proves the root check fires rather than
// the check passing by accident.
func TestEntitiesBound(t *testing.T) {
	dir := t.TempDir()
	events := []chain.Event{
		{Height: 5, TxID: "tx1", Vout: 0, Op: "claim_name", Name: "n", ClaimID: "c1"},
	}
	if _, err := WriteEntities(dir, events, nil, 10, 3, "tip"); err != nil {
		t.Fatal(err)
	}
	if !EntitiesBound(dir, 10, 3, "tip") {
		t.Error("freshly written entities reported unbound")
	}
	if EntitiesBound(dir, 11, 3, "tip") {
		t.Error("height mismatch reported bound")
	}
	if EntitiesBound(dir, 10, 4, "tip") {
		t.Error("trie height mismatch reported bound")
	}
	if EntitiesBound(dir, 10, 3, "other") {
		t.Error("tip hash mismatch reported bound")
	}

	if err := os.WriteFile(EntitiesPath(dir), []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if EntitiesBound(dir, 10, 3, "tip") {
		t.Error("tampered entities reported bound")
	}

	if EntitiesBound(t.TempDir(), 10, 3, "tip") {
		t.Error("missing entities reported bound")
	}
}

// TestWriteWinnersShardsRoundTrip pins that a written shard set places every
// winner in the slot its name hashes to, leaves exactly one file per occupied
// slot whose header verifies its sha256 and row count, and binds them to the
// checkpoint state like the single-file winners view. Unoccupied slots get no
// file.
func TestWriteWinnersShardsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	winners := map[string]Winner{
		"beta":  {Name: "beta", ClaimID: "b", TxID: "2", Vout: 1, Amount: 20},
		"alpha": {Name: "alpha", ClaimID: "a", TxID: "1", Vout: 0, Amount: 10},
		"gamma": {Name: "gamma", ClaimID: "g", TxID: "3", Vout: 2, Amount: 30},
	}
	m, err := WriteWinnersShards(dir, winners, 100, 5, "tiphash")
	if err != nil {
		t.Fatalf("WriteWinnersShards: %v", err)
	}
	if m.Format != WinnersShardsFormat || m.Height != 100 || m.TrieHeight != 5 || m.TipHash != "tiphash" || m.Bits != shardBits || m.Count != 3 {
		t.Fatalf("manifest = %+v", *m)
	}

	occupied, total := verifyShardFiles(t, WinnersShardsDir(dir), shardBits, func(name string, slot int, body []byte) int {
		count := 0
		dec := json.NewDecoder(bytes.NewReader(body))
		for dec.More() {
			var row Winner
			if err := dec.Decode(&row); err != nil {
				t.Fatalf("decode winner row in %s: %v", name, err)
			}
			count++
			if want := shardSlot(winnersShardDomain, row.Name, shardBits); want != slot {
				t.Errorf("row %q hashes to slot %d but sits in slot %d", row.Name, want, slot)
			}
		}
		return count
	})
	if total != m.Count {
		t.Errorf("slot counts sum to %d, manifest says %d", total, m.Count)
	}
	if m.Slots != len(occupied) {
		t.Errorf("manifest slots = %d, files on disk = %d", m.Slots, len(occupied))
	}

	for name := range winners {
		slot := shardSlot(winnersShardDomain, name, shardBits)
		if !occupied[slot] {
			t.Errorf("name %q hashes to slot %d but no file sits there", name, slot)
		}
	}
	for slot := 0; slot < 1<<shardBits; slot++ {
		_, err := os.Stat(filepath.Join(WinnersShardsDir(dir), shardFileName(shardBits, slot)))
		if occupied[slot] && err != nil {
			t.Errorf("occupied slot %d has no file", slot)
		}
		if !occupied[slot] && err == nil {
			t.Errorf("unoccupied slot %d has a file", slot)
		}
	}

}

// TestWriteWinnersShardsPrunesUnoccupied pins that a rewrite removes the slot
// files of slots whose last winner left: the departed name's file is gone, the
// manifest's slot count matches the new write, and the departed name resolves to
// no winner while the kept one still does.
func TestWriteWinnersShardsPrunesUnoccupied(t *testing.T) {
	dir := t.TempDir()
	keepName := "alpha"
	dropName := ""
	for _, cand := range []string{"beta", "gamma", "delta", "epsilon"} {
		if shardSlot(winnersShardDomain, cand, shardBits) != shardSlot(winnersShardDomain, keepName, shardBits) {
			dropName = cand
			break
		}
	}
	if dropName == "" {
		t.Fatal("no candidate name hashes to a slot distinct from the kept name")
	}

	first := map[string]Winner{
		keepName: {Name: keepName, ClaimID: "c1", TxID: "t1", Vout: 0, Amount: 1},
		dropName: {Name: dropName, ClaimID: "c2", TxID: "t2", Vout: 0, Amount: 2},
	}
	if _, err := WriteWinnersShards(dir, first, 10, 3, "tip-a"); err != nil {
		t.Fatalf("first write: %v", err)
	}
	dropSlot := shardSlot(winnersShardDomain, dropName, shardBits)
	dropPath := filepath.Join(WinnersShardsDir(dir), shardFileName(shardBits, dropSlot))
	if _, err := os.Stat(dropPath); err != nil {
		t.Fatalf("departed name's slot file missing before second write: %v", err)
	}

	second := map[string]Winner{
		keepName: {Name: keepName, ClaimID: "c1", TxID: "t1", Vout: 0, Amount: 1},
	}
	m2, err := WriteWinnersShards(dir, second, 20, 4, "tip-b")
	if err != nil {
		t.Fatalf("second write: %v", err)
	}
	if m2.Slots != 1 || m2.Count != 1 {
		t.Errorf("second write manifest = slots %d count %d, want 1 and 1: departed slot pruned", m2.Slots, m2.Count)
	}
	if _, err := os.Stat(dropPath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("stale slot file survived the prune (stat err: %v)", err)
	}
	if w, ok, err := LookupWinner(dir, dropName); ok || err != nil {
		t.Errorf("departed name must resolve to no winner, got winner=%+v ok=%v err=%v", w, ok, err)
	}
	if w, ok, err := LookupWinner(dir, keepName); !ok || err != nil || w.ClaimID != "c1" {
		t.Errorf("kept name must still resolve: winner=%+v ok=%v err=%v", w, ok, err)
	}
}

// TestWriteWinnersShardsSkipUnchanged pins what an unchanged rewrite does not
// repair. A slot whose rows hash to the sha256 the state file already records
// keeps its existing file even when that file's body was tampered with: the
// write skips it, and LookupWinner fails loudly on the header check. A deleted
// slot file is rewritten because the stat check fails, and a slot whose rows
// changed is always rewritten.
func TestWriteWinnersShardsSkipUnchanged(t *testing.T) {
	dir := t.TempDir()
	keepName := "alpha"
	otherName := ""
	for _, cand := range []string{"beta", "gamma", "delta", "epsilon"} {
		if shardSlot(winnersShardDomain, cand, shardBits) != shardSlot(winnersShardDomain, keepName, shardBits) {
			otherName = cand
			break
		}
	}
	if otherName == "" {
		t.Fatal("no candidate name hashes to a slot distinct from alpha")
	}
	winners := map[string]Winner{
		keepName:  {Name: keepName, ClaimID: "c1", TxID: "t1", Vout: 0, Amount: 1},
		otherName: {Name: otherName, ClaimID: "c2", TxID: "t2", Vout: 0, Amount: 2},
	}
	if _, err := WriteWinnersShards(dir, winners, 10, 3, "tip-a"); err != nil {
		t.Fatalf("first write: %v", err)
	}

	// Tamper with the kept name's slot file; its body no longer matches what the
	// state file records.
	keepPath := filepath.Join(WinnersShardsDir(dir), shardFileName(shardBits, shardSlot(winnersShardDomain, keepName, shardBits)))
	tamperBody(t, keepPath)

	// Rewrite the same winners at a new checkpoint. The kept name's rows are
	// unchanged, so its tampered file is skipped and lookup fails on the header
	// check.
	if _, err := WriteWinnersShards(dir, winners, 20, 4, "tip-b"); err != nil {
		t.Fatalf("second write: %v", err)
	}
	if _, _, err := LookupWinner(dir, keepName); err == nil {
		t.Error("tampered slot accepted; an unchanged rewrite should not repair it")
	}

	// Delete the other name's slot file: the stat check fails, so the rewrite
	// puts it back.
	otherPath := filepath.Join(WinnersShardsDir(dir), shardFileName(shardBits, shardSlot(winnersShardDomain, otherName, shardBits)))
	if err := os.Remove(otherPath); err != nil {
		t.Fatalf("remove other slot: %v", err)
	}
	if _, err := WriteWinnersShards(dir, winners, 30, 5, "tip-c"); err != nil {
		t.Fatalf("third write: %v", err)
	}
	w, ok, err := LookupWinner(dir, otherName)
	if !ok || err != nil || w.Amount != 2 {
		t.Errorf("deleted slot must be rewritten: winner=%+v ok=%v err=%v", w, ok, err)
	}

	// A changed row is always rewritten even though its file exists.
	changed := map[string]Winner{
		keepName:  {Name: keepName, ClaimID: "c1", TxID: "t1", Vout: 0, Amount: 1},
		otherName: {Name: otherName, ClaimID: "c3", TxID: "t3", Vout: 1, Amount: 7},
	}
	if _, err := WriteWinnersShards(dir, changed, 40, 6, "tip-d"); err != nil {
		t.Fatalf("fourth write: %v", err)
	}
	w, ok, err = LookupWinner(dir, otherName)
	if !ok || err != nil || w.ClaimID != "c3" || w.Amount != 7 {
		t.Errorf("changed row must be rewritten: winner=%+v ok=%v err=%v", w, ok, err)
	}
}

// TestLookupWinner pins that a reader finds each winner through its hashed
// slot, sees no winner for an absent name without an error, and never trusts a
// tampered slot file: flipping one body byte makes the header check fire instead
// of returning altered rows. A missing slot file reads as no winner, matching
// every other view: occupancy is file existence under the slim manifest.
func TestLookupWinner(t *testing.T) {
	dir := t.TempDir()
	winners := map[string]Winner{
		"alpha": {Name: "alpha", ClaimID: "a", TxID: "1", Vout: 0, Amount: 10},
		"beta":  {Name: "beta", ClaimID: "b", TxID: "2", Vout: 1, Amount: 20},
		"gamma": {Name: "gamma", ClaimID: "g", TxID: "3", Vout: 2, Amount: 30},
	}
	if _, err := WriteWinnersShards(dir, winners, 100, 5, "tiphash"); err != nil {
		t.Fatalf("WriteWinnersShards: %v", err)
	}

	for name, want := range winners {
		got, ok, err := LookupWinner(dir, name)
		if err != nil || !ok {
			t.Errorf("LookupWinner(%q) = (%+v, %v, %v), want found without error", name, got, ok, err)
			continue
		}
		if got != want {
			t.Errorf("LookupWinner(%q) = %+v, want %+v", name, got, want)
		}
	}
	if _, ok, err := LookupWinner(dir, "no-such-name"); err != nil || ok {
		t.Errorf("LookupWinner(absent) = (%v, %v), want not found without error", ok, err)
	}

	// Tamper with alpha's slot file: a lookup that resolves to it must fail.
	path := filepath.Join(WinnersShardsDir(dir), shardFileName(shardBits, shardSlot(winnersShardDomain, "alpha", shardBits)))
	tamperBody(t, path)
	if _, _, err := LookupWinner(dir, "alpha"); err == nil {
		t.Error("tampered shard accepted; header check did not fire")
	}

	// A missing slot file reads as no winner rather than an error: occupancy is
	// file existence under the slim manifest, so a deleted file cannot be
	// listed -- every view resolves it the same way. Checked against a fresh
	// write so the tampered slot above does not interfere.
	missDir := filepath.Join(t.TempDir(), "missing")
	if _, err := WriteWinnersShards(missDir, winners, 100, 5, "tiphash"); err != nil {
		t.Fatal(err)
	}
	betaSlot := shardSlot(winnersShardDomain, "beta", shardBits)
	if err := os.Remove(filepath.Join(WinnersShardsDir(missDir), shardFileName(shardBits, betaSlot))); err != nil {
		t.Fatal(err)
	}
	if w, ok, err := LookupWinner(missDir, "beta"); ok || err != nil {
		t.Errorf("missing slot file: want no winner without error, got winner=%+v ok=%v err=%v", w, ok, err)
	}

	// A manifest whose layout disagrees with the writer's must fail loudly;
	// trusting its bits would resolve keys into a different slot and miss
	// silently. Checked against a fresh view so no earlier case interferes.
	layoutDir := filepath.Join(t.TempDir(), "layout")
	if _, err := WriteWinnersShards(layoutDir, winners, 100, 5, "tiphash"); err != nil {
		t.Fatal(err)
	}
	md, err := os.ReadFile(WinnersShardsManifestPath(layoutDir))
	if err != nil {
		t.Fatal(err)
	}
	var sm ShardManifest
	if err := json.Unmarshal(md, &sm); err != nil {
		t.Fatal(err)
	}
	sm.Bits = shardBits + 1
	tamperedLayout, err := json.Marshal(sm)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(WinnersShardsManifestPath(layoutDir), tamperedLayout, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LookupWinner(layoutDir, "alpha"); err == nil {
		t.Error("tampered bits: want an error, got a silent miss")
	}
}

// TestWinnersShardsBound pins the manifest-only bound check: a freshly written
// shard set is bound, any checkpoint component mismatch is not, and a missing
// manifest is not. A tampered slot file stays bound — the check reads only the
// manifest, and LookupWinner catches that tampering per fetch instead.
func TestWinnersShardsBound(t *testing.T) {
	dir := t.TempDir()
	winners := map[string]Winner{"alpha": {Name: "alpha", ClaimID: "a", TxID: "1"}}
	if _, err := WriteWinnersShards(dir, winners, 10, 3, "tip"); err != nil {
		t.Fatal(err)
	}
	if !WinnersShardsBound(dir, 10, 3, "tip") {
		t.Error("freshly written shards reported unbound")
	}
	if WinnersShardsBound(dir, 11, 3, "tip") {
		t.Error("height mismatch reported bound")
	}
	if WinnersShardsBound(dir, 10, 4, "tip") {
		t.Error("trie height mismatch reported bound")
	}
	if WinnersShardsBound(dir, 10, 3, "other") {
		t.Error("tip hash mismatch reported bound")
	}

	entries, err := os.ReadDir(WinnersShardsDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	var path string
	for _, e := range entries {
		if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			path = filepath.Join(WinnersShardsDir(dir), e.Name())
			break
		}
	}
	if path == "" {
		t.Fatal("no shard file on disk")
	}
	tamperBody(t, path)
	if !WinnersShardsBound(dir, 10, 3, "tip") {
		t.Error("slot tamper flipped the manifest-only bound check")
	}

	if err := os.Remove(WinnersShardsManifestPath(dir)); err != nil {
		t.Fatal(err)
	}
	if WinnersShardsBound(dir, 10, 3, "tip") {
		t.Error("missing shards reported bound")
	}
}

// TestWinnerSlotDeterministic pins that slot assignment is stable and stays
// inside the slot count for any name, including the empty one.
func TestWinnerSlotDeterministic(t *testing.T) {
	for _, name := range []string{"", "alpha", "beta", fixtureName} {
		s := shardSlot(winnersShardDomain, name, shardBits)
		if again := shardSlot(winnersShardDomain, name, shardBits); s != again {
			t.Errorf("slot for %q unstable: %d then %d", name, s, again)
		}
		if s < 0 || s >= 1<<shardBits {
			t.Errorf("slot for %q = %d, outside [0, %d)", name, s, 1<<shardBits)
		}
	}
}

func TestEntitySlotDeterministic(t *testing.T) {
	for _, name := range []string{"", "alpha", "beta", fixtureName} {
		s := shardSlot(entitiesShardDomain, name, entityShardBits)
		if again := shardSlot(entitiesShardDomain, name, entityShardBits); s != again {
			t.Errorf("slot for %q unstable: %d then %d", name, s, again)
		}
		if s < 0 || s >= 1<<entityShardBits {
			t.Errorf("slot for %q = %d, outside [0, %d)", name, s, 1<<entityShardBits)
		}
	}
}

// TestWriteEntityShardsRoundTrip pins that a written entity shard set places
// every entity row in the slot its name hashes to, leaves exactly one file per
// occupied slot whose header verifies its sha256 and row count, keeps rows
// within a slot sorted by name, carries the winner flag through grouping, and
// binds them to the checkpoint state. Unoccupied slots get no file.
func TestWriteEntityShardsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	events := []chain.Event{
		{Height: 1, TxID: "t1", Vout: 0, Op: opClaimName, Name: "alpha", ClaimID: "a1", Amount: 10},
		{Height: 2, TxID: "t2", Vout: 0, Op: opUpdateClaim, Name: "alpha", ClaimID: "a1", Amount: 10},
		{Height: 3, TxID: "t3", Vout: 0, Op: opClaimName, Name: "beta", ClaimID: "b1", Amount: 20},
		// A support is a bet on a claim, not a record of it: no row.
		{Height: 4, TxID: "t4", Vout: 0, Op: "support_claim", Name: "beta", ClaimID: "b1", Amount: 5},
		// An unresolved spend has nothing to attach to: dropped.
		{Height: 5, TxID: "t5", Op: opClaimSpend, ClaimID: ""},
		// A spend of a claim this coverage never saw created: dropped.
		{Height: 6, TxID: "t6", Op: opClaimSpend, ClaimID: "orphan"},
	}
	winners := map[string]Winner{"alpha": {Name: "alpha", ClaimID: "a1", TxID: "t1", Vout: 0, Amount: 10}}
	m, err := WriteEntityShards(dir, events, winners, 100, 5, "tiphash")
	if err != nil {
		t.Fatalf("WriteEntityShards: %v", err)
	}
	if m.Format != EntityShardsFormat || m.Height != 100 || m.TrieHeight != 5 || m.TipHash != "tiphash" || m.Bits != entityShardBits || m.Count != 2 {
		t.Fatalf("manifest = %+v, want format %s height 100 trie height 5 tip tiphash bits %d count 2",
			*m, EntityShardsFormat, entityShardBits)
	}

	occupied, total := verifyShardFiles(t, EntityShardsDir(dir), entityShardBits, func(name string, slot int, body []byte) int {
		count := 0
		prevName := ""
		dec := json.NewDecoder(bytes.NewReader(body))
		for dec.More() {
			var row Entity
			if err := dec.Decode(&row); err != nil {
				t.Fatalf("decode entity row in %s: %v", name, err)
			}
			count++
			if want := shardSlot(entitiesShardDomain, row.Name, entityShardBits); want != slot {
				t.Errorf("row %q hashes to slot %d but sits in slot %d", row.Name, want, slot)
			}
			if count > 1 && row.Name < prevName {
				t.Errorf("slot %d rows not sorted by name: %s after %s", slot, row.Name, prevName)
			}
			prevName = row.Name
			switch row.Name {
			case "alpha":
				if len(row.Claims) != 1 || row.Claims[0].ClaimID != "a1" || !row.Claims[0].Winner || len(row.Claims[0].Records) != 2 {
					t.Errorf("alpha row = %+v, want one claim a1 flagged winner with two records", row.Claims)
				}
			case "beta":
				if len(row.Claims) != 1 || row.Claims[0].ClaimID != "b1" || row.Claims[0].Winner {
					t.Errorf("beta row = %+v, want one unflagged claim b1", row.Claims)
				}
			}
		}
		return count
	})
	if total != m.Count {
		t.Errorf("slot counts sum to %d, manifest says %d", total, m.Count)
	}
	if m.Slots != len(occupied) {
		t.Errorf("manifest slots = %d, files on disk = %d", m.Slots, len(occupied))
	}

	for _, name := range []string{"alpha", "beta"} {
		if slot := shardSlot(entitiesShardDomain, name, entityShardBits); !occupied[slot] {
			t.Errorf("name %q hashes to slot %d, manifest does not list it", name, slot)
		}
	}
	for slot := 0; slot < 1<<entityShardBits; slot++ {
		_, err := os.Stat(filepath.Join(EntityShardsDir(dir), shardFileName(entityShardBits, slot)))
		if occupied[slot] && err != nil {
			t.Errorf("occupied slot %d has no file", slot)
		}
		if !occupied[slot] && err == nil {
			t.Errorf("unoccupied slot %d has a file", slot)
		}
	}

}

// TestWriteEntityShardsPrunesUnoccupied pins that a rewrite removes the slot
// files of slots whose last entity row left: the departed name's file is gone,
// the manifest's slot count matches the new write, and the departed name
// resolves to no entity while the kept one still does.
func TestWriteEntityShardsPrunesUnoccupied(t *testing.T) {
	dir := t.TempDir()
	keepName := "alpha"
	dropName := ""
	for _, cand := range []string{"beta", "gamma", "delta", "epsilon"} {
		if shardSlot(entitiesShardDomain, cand, entityShardBits) != shardSlot(entitiesShardDomain, keepName, entityShardBits) {
			dropName = cand
			break
		}
	}
	if dropName == "" {
		t.Fatal("no candidate name hashes to a slot distinct from the kept name")
	}

	first := []chain.Event{
		{Height: 1, TxID: "t1", Vout: 0, Op: opClaimName, Name: keepName, ClaimID: "c1", Amount: 1},
		{Height: 2, TxID: "t2", Vout: 0, Op: opClaimName, Name: dropName, ClaimID: "c2", Amount: 2},
	}
	if _, err := WriteEntityShards(dir, first, nil, 10, 3, "tip-a"); err != nil {
		t.Fatalf("first write: %v", err)
	}
	dropSlot := shardSlot(entitiesShardDomain, dropName, entityShardBits)
	dropPath := filepath.Join(EntityShardsDir(dir), shardFileName(entityShardBits, dropSlot))
	if _, err := os.Stat(dropPath); err != nil {
		t.Fatalf("departed name's slot file missing before second write: %v", err)
	}

	second := []chain.Event{
		{Height: 1, TxID: "t1", Vout: 0, Op: opClaimName, Name: keepName, ClaimID: "c1", Amount: 1},
	}
	m2, err := WriteEntityShards(dir, second, nil, 20, 4, "tip-b")
	if err != nil {
		t.Fatalf("second write: %v", err)
	}
	if m2.Slots != 1 || m2.Count != 1 {
		t.Errorf("second write manifest = slots %d count %d, want 1 and 1: departed slot pruned", m2.Slots, m2.Count)
	}
	if _, err := os.Stat(dropPath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("stale slot file survived the prune (stat err: %v)", err)
	}
	if e, ok, err := LookupEntity(dir, dropName); ok || err != nil {
		t.Errorf("departed name must resolve to no entity, got entity=%+v ok=%v err=%v", e, ok, err)
	}
	if e, ok, err := LookupEntity(dir, keepName); !ok || err != nil || len(e.Claims) != 1 || e.Claims[0].ClaimID != "c1" {
		t.Errorf("kept name must still resolve: entity=%+v ok=%v err=%v", e, ok, err)
	}
}

// TestWriteEntityShardsSkipUnchanged pins what an unchanged rewrite does not
// repair. A slot whose rows hash to the sha256 the state file already records
// keeps its existing file even when that file's body was tampered with: the
// write skips it, and LookupEntity fails loudly on the header check.
// A deleted slot file is rewritten because the stat check fails, and a slot
// whose rows changed is always rewritten.
func TestWriteEntityShardsSkipUnchanged(t *testing.T) {
	dir := t.TempDir()
	keepName := "alpha"
	otherName := ""
	for _, cand := range []string{"beta", "gamma", "delta", "epsilon"} {
		if shardSlot(entitiesShardDomain, cand, entityShardBits) != shardSlot(entitiesShardDomain, keepName, entityShardBits) {
			otherName = cand
			break
		}
	}
	if otherName == "" {
		t.Fatal("no candidate name hashes to a slot distinct from alpha")
	}
	events := []chain.Event{
		{Height: 1, TxID: "t1", Vout: 0, Op: opClaimName, Name: keepName, ClaimID: "c1", Amount: 1},
		{Height: 2, TxID: "t2", Vout: 0, Op: opClaimName, Name: otherName, ClaimID: "c2", Amount: 2},
	}
	winners := map[string]Winner{otherName: {Name: otherName, ClaimID: "c2", TxID: "t2", Vout: 0, Amount: 2}}
	if _, err := WriteEntityShards(dir, events, winners, 10, 3, "tip-a"); err != nil {
		t.Fatalf("first write: %v", err)
	}

	// Tamper with the kept name's slot file; its body no longer matches what the
	// state file records.
	keepPath := filepath.Join(EntityShardsDir(dir), shardFileName(entityShardBits, shardSlot(entitiesShardDomain, keepName, entityShardBits)))
	tamperBody(t, keepPath)

	// Rewrite the same state at a new checkpoint. The kept name's rows are
	// unchanged, so its tampered file is skipped and lookup fails on the sha256.
	if _, err := WriteEntityShards(dir, events, winners, 20, 4, "tip-b"); err != nil {
		t.Fatalf("second write: %v", err)
	}
	if _, _, err := LookupEntity(dir, keepName); err == nil {
		t.Error("tampered slot accepted; an unchanged rewrite should not repair it")
	}

	// Delete the other name's slot file: the stat check fails, so the rewrite
	// puts it back.
	otherPath := filepath.Join(EntityShardsDir(dir), shardFileName(entityShardBits, shardSlot(entitiesShardDomain, otherName, entityShardBits)))
	if err := os.Remove(otherPath); err != nil {
		t.Fatalf("remove other slot: %v", err)
	}
	if _, err := WriteEntityShards(dir, events, winners, 30, 5, "tip-c"); err != nil {
		t.Fatalf("third write: %v", err)
	}
	e, ok, err := LookupEntity(dir, otherName)
	if !ok || err != nil || len(e.Claims) != 1 || e.Claims[0].ClaimID != "c2" || !e.Claims[0].Winner {
		t.Errorf("deleted slot must be rewritten: entity=%+v ok=%v err=%v", e, ok, err)
	}

	// A changed winner flag is always rewritten even though its file exists; the
	// changed rewrite also repairs the tampered slot it replaces.
	flipped := map[string]Winner{keepName: {Name: keepName, ClaimID: "c1", TxID: "t1", Vout: 0, Amount: 1}}
	if _, err := WriteEntityShards(dir, events, flipped, 40, 6, "tip-d"); err != nil {
		t.Fatalf("fourth write: %v", err)
	}
	e, ok, err = LookupEntity(dir, keepName)
	if !ok || err != nil || !e.Claims[0].Winner {
		t.Errorf("changed row must be rewritten: entity=%+v ok=%v err=%v", e, ok, err)
	}
	e, ok, err = LookupEntity(dir, otherName)
	if !ok || err != nil || e.Claims[0].Winner {
		t.Errorf("departed winner flag must be gone: entity=%+v ok=%v err=%v", e, ok, err)
	}
}

// TestLookupEntity pins that a reader finds each entity row through its hashed
// slot, sees no entity for an absent name without an error, and never trusts a
// tampered slot file: flipping one body byte makes the header check fire instead
// of returning altered rows. A missing slot file reads as no entity, matching
// every other view: occupancy is file existence under the slim manifest.
func TestLookupEntity(t *testing.T) {
	dir := t.TempDir()
	events := []chain.Event{
		{Height: 1, TxID: "t1", Vout: 0, Op: opClaimName, Name: "alpha", ClaimID: "a1", Amount: 10},
		{Height: 2, TxID: "t2", Vout: 0, Op: opUpdateClaim, Name: "alpha", ClaimID: "a1", Amount: 10},
		{Height: 3, TxID: "t3", Vout: 0, Op: opClaimName, Name: "beta", ClaimID: "b1", Amount: 20},
	}
	if _, err := WriteEntityShards(dir, events, nil, 100, 5, "tiphash"); err != nil {
		t.Fatalf("WriteEntityShards: %v", err)
	}

	want := map[string]struct{ claims, records int }{"alpha": {1, 2}, "beta": {1, 1}}
	for name, w := range want {
		got, ok, err := LookupEntity(dir, name)
		if err != nil || !ok {
			t.Errorf("LookupEntity(%q) = (%+v, %v, %v), want found without error", name, got, ok, err)
			continue
		}
		if got.Name != name {
			t.Errorf("LookupEntity(%q) returned entity for %q", name, got.Name)
		}
		if len(got.Claims) != w.claims {
			t.Errorf("LookupEntity(%q) claims = %d, want %d", name, len(got.Claims), w.claims)
			continue
		}
		if len(got.Claims[0].Records) != w.records {
			t.Errorf("LookupEntity(%q) records = %d, want %d", name, len(got.Claims[0].Records), w.records)
		}
		if got.Claims[0].Winner {
			t.Errorf("LookupEntity(%q) flagged a winner with no winners map", name)
		}
	}
	if _, ok, err := LookupEntity(dir, "no-such-name"); err != nil || ok {
		t.Errorf("LookupEntity(absent) = (%v, %v), want not found without error", ok, err)
	}

	// Tamper with alpha's slot file: a lookup that resolves to it must fail.
	path := filepath.Join(EntityShardsDir(dir), shardFileName(entityShardBits, shardSlot(entitiesShardDomain, "alpha", entityShardBits)))
	tamperBody(t, path)
	if _, _, err := LookupEntity(dir, "alpha"); err == nil {
		t.Error("tampered shard accepted; header check did not fire")
	}

	// A missing slot file reads as no entity rather than an error: occupancy is
	// file existence under the slim manifest, so a deleted file cannot be
	// listed -- every view resolves it the same way. Checked against a fresh
	// write so the tampered slot above does not interfere.
	missDir := filepath.Join(t.TempDir(), "missing")
	if _, err := WriteEntityShards(missDir, events, nil, 100, 5, "tiphash"); err != nil {
		t.Fatal(err)
	}
	betaSlot := shardSlot(entitiesShardDomain, "beta", entityShardBits)
	if err := os.Remove(filepath.Join(EntityShardsDir(missDir), shardFileName(entityShardBits, betaSlot))); err != nil {
		t.Fatal(err)
	}
	if e, ok, err := LookupEntity(missDir, "beta"); ok || err != nil {
		t.Errorf("missing slot file: want no entity without error, got entity=%+v ok=%v err=%v", e, ok, err)
	}

	// A manifest whose layout disagrees with the writer's must fail loudly;
	// trusting its bits would resolve keys into a different slot and miss
	// silently. Checked against a fresh view so no earlier case interferes --
	// an earlier deleted shard file could otherwise satisfy the error check
	// through a read failure instead of layout rejection.
	layoutDir := filepath.Join(t.TempDir(), "layout")
	if _, err := WriteEntityShards(layoutDir, events, nil, 100, 5, "tiphash"); err != nil {
		t.Fatal(err)
	}
	md, err := os.ReadFile(EntityShardsManifestPath(layoutDir))
	if err != nil {
		t.Fatal(err)
	}
	var sm ShardManifest
	if err := json.Unmarshal(md, &sm); err != nil {
		t.Fatal(err)
	}
	sm.Bits = entityShardBits + 1
	tamperedLayout, err := json.Marshal(sm)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(EntityShardsManifestPath(layoutDir), tamperedLayout, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LookupEntity(layoutDir, "alpha"); err == nil {
		t.Error("tampered bits: want an error, got a silent miss")
	}
}

// TestEntityShardsBound pins the manifest-only bound check for the entity shard
// set: a freshly written set is bound, any checkpoint component mismatch is not,
// and a missing manifest is not. A tampered slot file stays bound — the check
// reads only the manifest, and LookupEntity catches that tampering per fetch
// instead.
func TestEntityShardsBound(t *testing.T) {
	dir := t.TempDir()
	events := []chain.Event{{Height: 1, TxID: "t1", Vout: 0, Op: opClaimName, Name: "alpha", ClaimID: "a1"}}
	if _, err := WriteEntityShards(dir, events, nil, 10, 3, "tip"); err != nil {
		t.Fatal(err)
	}
	if !EntityShardsBound(dir, 10, 3, "tip") {
		t.Error("freshly written shards reported unbound")
	}
	if EntityShardsBound(dir, 11, 3, "tip") {
		t.Error("height mismatch reported bound")
	}
	if EntityShardsBound(dir, 10, 4, "tip") {
		t.Error("trie height mismatch reported bound")
	}
	if EntityShardsBound(dir, 10, 3, "other") {
		t.Error("tip hash mismatch reported bound")
	}
	if EntityShardsBound(t.TempDir(), 10, 3, "tip") {
		t.Error("missing manifest reported bound")
	}

	entries, err := os.ReadDir(EntityShardsDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	var path string
	for _, e := range entries {
		if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			path = filepath.Join(EntityShardsDir(dir), e.Name())
			break
		}
	}
	if path == "" {
		t.Fatal("no shard file on disk")
	}
	tamperBody(t, path)
	if !EntityShardsBound(dir, 10, 3, "tip") {
		t.Error("tampered slot reported unbound; the bound check should read only the manifest")
	}
}

// TestWriteEntityViewsMatchesIndividualWrites pins that writing both entity
// views in one grouped pass produces byte-identical files to writing them
// separately. The commit window shares the grouping pass; this test is what
// says sharing cannot change an output byte.
func TestWriteEntityViewsMatchesIndividualWrites(t *testing.T) {
	events := []chain.Event{
		{Height: 1, TxID: "t1", Op: opClaimName, Name: "alpha", ClaimID: "a1", Amount: 10},
		{Height: 2, TxID: "t2", Op: opUpdateClaim, Name: "alpha", ClaimID: "a1", Amount: 20},
		{Height: 3, TxID: "t3", Op: opClaimName, Name: "beta", ClaimID: "b1", Amount: 5},
		{Height: 4, TxID: "t4", Op: "support_claim", Name: "beta", ClaimID: "s1", Amount: 2},
	}
	winners := map[string]Winner{"alpha": {Name: "alpha", ClaimID: "a1"}}

	splitDir := t.TempDir()
	if _, err := WriteEntities(splitDir, events, winners, 100, 5, "tiphash"); err != nil {
		t.Fatalf("WriteEntities: %v", err)
	}
	if _, err := WriteEntityShards(splitDir, events, winners, 100, 5, "tiphash"); err != nil {
		t.Fatalf("WriteEntityShards: %v", err)
	}

	combinedDir := t.TempDir()
	em, sm, err := WriteEntityViews(combinedDir, events, winners, 100, 5, "tiphash")
	if err != nil {
		t.Fatalf("WriteEntityViews: %v", err)
	}
	if em == nil || sm == nil {
		t.Fatal("combined write returned a nil manifest")
	}

	splitFiles := walkTree(t, splitDir)
	combinedFiles := walkTree(t, combinedDir)
	if _, ok := splitFiles[filepath.Base(EntitiesPath(splitDir))]; !ok {
		t.Fatal("separate write did not produce the entities file")
	}
	if _, ok := combinedFiles[filepath.Base(EntityShardsManifestPath(combinedDir))]; !ok {
		t.Fatal("combined write did not produce the shard manifest")
	}
	if len(splitFiles) != len(combinedFiles) {
		t.Fatalf("file counts differ: separate wrote %d files, combined wrote %d", len(splitFiles), len(combinedFiles))
	}
	for name, want := range splitFiles {
		got, ok := combinedFiles[name]
		if !ok {
			t.Fatalf("combined write is missing %s", name)
		}
		if !bytes.Equal(want, got) {
			t.Errorf("%s differs between separate and combined writes", name)
		}
	}
}

// walkTree maps every file under root to its bytes, keyed by relative path.
func walkTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		files[rel] = data
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return files
}

// TestOpenReportsUnusableStateAsError asserts a panic inside the trie
// constructor surfaces as an error, which the daemon treats as unusable state
// and rebuilds, rather than ending the process.
func TestOpenReportsUnusableStateAsError(t *testing.T) {
	orig := newClaimTrie
	newClaimTrie = func(config.Config) (*claimtrie.ClaimTrie, error) {
		panic("close of closed channel")
	}
	defer func() { newClaimTrie = orig }()
	ct, err := Open(t.TempDir())
	if err == nil {
		t.Fatal("open succeeded, want an error")
	}
	if ct != nil {
		t.Fatalf("trie returned with error: %v", ct)
	}
	if !strings.Contains(err.Error(), "close of closed channel") {
		t.Fatalf("error = %v, want the panic message carried through", err)
	}
}

// TestCheckpointStreamedMatchesCopied saves the same unspent set through both
// checkpoint writers and decodes both files: the streamed writer must produce
// bytes that reload identically, so the commit path can encode without a copy.
func TestCheckpointStreamedMatchesCopied(t *testing.T) {
	op := wire.OutPoint{Hash: chainhash.Hash{4, 5, 6}, Index: 9}
	ex := NewExtractor()
	ex.LoadUTXOs(map[wire.OutPoint][]byte{op: []byte("streamed script")})
	dir := t.TempDir()
	copiedPath := CheckpointPath(dir + "/copied")
	if err := SaveCheckpoint(copiedPath, Checkpoint{Height: 7, TrieHeight: 3, Hash: "h", UTXOs: ex.ExportUTXOs()}); err != nil {
		t.Fatal(err)
	}
	streamPath := CheckpointPath(dir + "/streamed")
	if err := SaveCheckpointUTXOs(streamPath, 7, 3, "h", ex.UnspentUTXOs()); err != nil {
		t.Fatal(err)
	}
	gotCopied, err := LoadCheckpoint(copiedPath)
	if err != nil {
		t.Fatal(err)
	}
	gotStreamed, err := LoadCheckpoint(streamPath)
	if err != nil {
		t.Fatal(err)
	}
	if gotCopied.Height != gotStreamed.Height || gotCopied.TrieHeight != gotStreamed.TrieHeight || gotCopied.Hash != gotStreamed.Hash {
		t.Fatalf("checkpoint fields differ: %+v vs %+v", gotCopied, gotStreamed)
	}
	if len(gotStreamed.UTXOs) != 1 || !bytes.Equal(gotStreamed.UTXOs[op], []byte("streamed script")) {
		t.Fatalf("streamed utxo mismatch: %v", gotStreamed.UTXOs)
	}

	// AdoptUTXOs must share the caller's map, not copy it: a later change to the
	// source is visible through the extractor, which is what lets the rebuild
	// hand its set over without a second copy.
	src := map[wire.OutPoint][]byte{op: []byte("owned")}
	adopted := NewExtractor()
	adopted.AdoptUTXOs(src)
	src[op] = []byte("mutated")
	if got := adopted.UnspentUTXOs()[op]; !bytes.Equal(got, []byte("mutated")) {
		t.Fatalf("AdoptUTXOs copied instead of sharing: %v", got)
	}
}

func TestAdoptNilUTXOsIsUsable(t *testing.T) {
	e := NewExtractor()
	e.AdoptUTXOs(nil)
	if e.UnspentUTXOs() == nil {
		t.Fatal("adopted set is nil; want an empty writable map")
	}
	if got := e.UTXOCount(); got != 0 {
		t.Fatalf("unspent count = %d, want 0", got)
	}
}

func TestCheckpointStreamRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := CheckpointPath(dir)
	utxos := map[wire.OutPoint][]byte{}
	for i := uint32(0); i < 50; i++ {
		var op wire.OutPoint
		// Every byte of the txid carries signal, including the high half: a record
		// that keeps only part of it would decode to a different key.
		for j := range op.Hash {
			op.Hash[j] = byte(uint32(j)*7 + i)
		}
		op.Index = i
		utxos[op] = []byte{byte(i + 1), byte(i + 2), byte(i + 3)}
	}
	if err := SaveCheckpointUTXOs(path, 1234, 5678, "tiphash", utxos); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadCheckpoint(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.Height != 1234 || got.TrieHeight != 5678 || got.Hash != "tiphash" {
		t.Fatalf("header = (%d, %d, %q), want (1234, 5678, tiphash)", got.Height, got.TrieHeight, got.Hash)
	}
	if len(got.UTXOs) != len(utxos) {
		t.Fatalf("entries = %d, want %d", len(got.UTXOs), len(utxos))
	}
	for op, want := range utxos {
		gotScript, ok := got.UTXOs[op]
		if !ok {
			t.Fatalf("outpoint %s missing from the loaded set", op)
		}
		if string(gotScript) != string(want) {
			t.Fatalf("script for %s = %x, want %x", op, gotScript, want)
		}
	}
}

func TestCheckpointLegacyGobStillLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), checkpointName)
	utxos := map[wire.OutPoint][]byte{}
	var op wire.OutPoint
	op.Index = 7
	utxos[op] = []byte("legacy")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := gob.NewEncoder(f).Encode(Checkpoint{Height: 9, TrieHeight: 3, Hash: "old", UTXOs: utxos}); err != nil {
		_ = f.Close()
		t.Fatalf("encode: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	got, err := LoadCheckpoint(path)
	if err != nil {
		t.Fatalf("load legacy checkpoint: %v", err)
	}
	if got.Height != 9 || got.Hash != "old" || len(got.UTXOs) != 1 {
		t.Fatalf("legacy decode = (%d, %q, %d entries), want (9, old, 1)", got.Height, got.Hash, len(got.UTXOs))
	}
}

func TestCheckpointRejectsOversizedRecordLength(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("CLCKPT1\x00")
	for _, v := range []int64{7, 3} {
		if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
			t.Fatalf("write header: %v", err)
		}
	}
	if err := binary.Write(&buf, binary.LittleEndian, uint32(4)); err != nil {
		t.Fatalf("write hash length: %v", err)
	}
	buf.WriteString("hash")
	if err := binary.Write(&buf, binary.LittleEndian, uint32(0xFFFFFFFF)); err != nil {
		t.Fatalf("write script length: %v", err)
	}
	buf.Write(make([]byte, recSize)) // the outpoint a record claims
	buf.WriteString("tail")

	path := filepath.Join(t.TempDir(), checkpointName)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := LoadCheckpoint(path)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("load succeeded; want a truncated-record error")
	}
	grown := after.TotalAlloc - before.TotalAlloc
	if grown > 8<<20 {
		t.Fatalf("loaded a %d-byte length by allocating %d bytes; want growth bounded by the file", 0xFFFFFFFF, grown)
	}
}

func TestCheckpointLoadAllocatesPayloadSizedBuffers(t *testing.T) {
	const entries = 20000
	script := make([]byte, 800)
	utxos := map[wire.OutPoint][]byte{}
	for i := uint32(0); i < entries; i++ {
		var op wire.OutPoint
		for j := range op.Hash {
			op.Hash[j] = byte(uint32(j)*7 + i)
		}
		op.Index = i
		utxos[op] = script
	}
	path := filepath.Join(t.TempDir(), checkpointName)
	if err := SaveCheckpointUTXOs(path, 1, 1, "h", utxos); err != nil {
		t.Fatalf("save: %v", err)
	}
	payload := uint64(entries) * uint64(len(script))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	cp, err := LoadCheckpoint(path)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cp.UTXOs) != entries {
		t.Fatalf("entries = %d, want %d", len(cp.UTXOs), entries)
	}
	grown := after.TotalAlloc - before.TotalAlloc
	if grown > payload*2 {
		t.Fatalf("loaded %d payload bytes by allocating %d; doubling as bytes arrive retains several times the payload per record", payload, grown)
	}
}
