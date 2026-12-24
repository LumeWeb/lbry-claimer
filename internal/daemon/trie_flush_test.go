package daemon

import (
	"testing"

	"go.lumeweb.com/lbry-claimer/internal/trie"
)

// TestCommitFlushesTriePerRange pins the invariant that the checkpoint never
// claims trie state which is not durable: after a run commits ranges, a fresh
// open of the store must see the trie height the checkpoint recorded. Without
// the per-range flush lbcd keeps the trie in memory until Close, so a hard kill
// would leave the persisted height behind and this assertion fails.
func TestCommitFlushesTriePerRange(t *testing.T) {
	cfg := fixtureConfig(t)
	runToCheckpoint(t, cfg, 145008)

	cp, err := trie.LoadCheckpoint(trie.CheckpointPath(trie.Dir(cfg.Store.Dir)))
	if err != nil {
		t.Fatalf("load checkpoint: %v", err)
	}
	ct, err := trie.Open(trie.Dir(cfg.Store.Dir))
	if err != nil {
		t.Fatalf("open claim trie: %v", err)
	}
	defer ct.Close()
	if got := int64(ct.Height()); got != cp.TrieHeight {
		t.Fatalf("persisted trie height %d does not match checkpoint trie height %d", got, cp.TrieHeight)
	}
}
