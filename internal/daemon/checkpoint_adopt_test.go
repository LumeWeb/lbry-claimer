package daemon

import (
	"context"
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/trie"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestResumeAdoptsCheckpointUTXOs(t *testing.T) {
	srcCopy := t.TempDir()
	copyDir(t, "../source/testdata/blocks", srcCopy)

	cfg := fixtureConfig(t)
	cfg.Source.Dir = srcCopy
	runToCheckpoint(t, cfg, 145008)

	ranges, err := scan.VerifiedRanges(cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	cpPath := trie.CheckpointPath(trie.Dir(cfg.Store.Dir))
	want, err := trie.LoadCheckpoint(cpPath)
	if err != nil {
		t.Fatalf("checkpoint missing: %v", err)
	}
	if len(want.UTXOs) == 0 {
		t.Skip("fixture coverage produced no unspent outputs to adopt")
	}

	core, logs := observer.New(zap.InfoLevel)
	src, err := Source(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := New(cfg, zap.New(core), src)
	r.initViewState()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := r.openTrie(ctx, ranges); err != nil {
		t.Fatalf("openTrie resumed from checkpoint: %v", err)
	}
	defer r.ct.Close()

	if len(logs.FilterMessage("claimtrie rebuilt").All()) > 0 {
		t.Fatal("rebuild path ran; adoption would be certified without a resume")
	}
	if r.cp.UTXOs != nil {
		t.Errorf("checkpoint retained %d UTXO entries after adoption; want the set to live only in the extractor", len(r.cp.UTXOs))
	}
	if got := r.ext.UTXOCount(); got != len(want.UTXOs) {
		t.Errorf("extractor holds %d unspent outputs, checkpoint carried %d", got, len(want.UTXOs))
	}
}
