package daemon

import (
	"fmt"
	"os"
	"testing"
	"time"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/trie"
)

// TestProbeSeedPhases times the startup seed pass phase by phase over an
// existing store (PROBE_STORE, default /mnt/data) so the Move 1 decision rests
// on measured shares, not preference. Read-only: nothing is written to the store.
func TestProbeSeedPhases(t *testing.T) {
	store := os.Getenv("PROBE_STORE")
	if store == "" {
		t.Skip("probe store not set; run with PROBE_STORE=<dir> to measure")
	}
	start := time.Now()
	ranges, err := scan.VerifiedRanges(store)
	if err != nil {
		t.Fatal(err)
	}
	walk := time.Since(start)
	if len(ranges) == 0 {
		t.Skip("no verified ranges")
	}
	// Sample evenly spaced ranges, excluding the newest few: the live store's
	// last windows may be mid-commit while the probe reads.
	if sample := os.Getenv("PROBE_SAMPLE"); sample != "" {
		var n int
		if _, err := fmt.Sscanf(sample, "%d", &n); err == nil && n > 0 && n < len(ranges) {
			span := len(ranges) - 4
			step := span / n
			if step < 1 {
				step = 1
			}
			sampled := make([]scan.Range, 0, n)
			for i := 0; i < span && len(sampled) < n; i += step {
				sampled = append(sampled, ranges[i])
			}
			ranges = sampled
		}
	}

	var (
		readEvents   time.Duration
		fillValues   time.Duration
		restoreSpend time.Duration
		viewAdds     time.Duration
		contentT     time.Duration
		tokenT       time.Duration
		channelT     time.Duration
		namesT       time.Duration
		urisT        time.Duration
		events       int
	)
	spends := claim.NewSpendIndex()
	content := trie.NewContentShardSet()
	token := trie.NewTokenShardSet()
	channel := trie.NewChannelShardSet()
	names := trie.NewNameShardSet()
	uris := trie.NewUriShardSet()
	keys := make(map[string][]trie.ChannelKey)

	for _, rg := range ranges {
		t0 := time.Now()
		ev, err := scan.ReadEvents(rg.Dir)
		if err != nil {
			t.Fatal(err)
		}
		readEvents += time.Since(t0)

		t0 = time.Now()
		if err := scan.FillEventValues(rg.Dir, ev); err != nil {
			t.Fatal(err)
		}
		fillValues += time.Since(t0)

		t0 = time.Now()
		spends.Restore(ev)
		restoreSpend += time.Since(t0)

		t0 = time.Now()
		content.Add(trie.ContentRowsFrom(ev))
		contentT += time.Since(t0)
		t0 = time.Now()
		token.Add(trie.TokenRowsFrom(ev))
		tokenT += time.Since(t0)
		t0 = time.Now()
		rows, _ := trie.ChannelRowsFrom(ev, keys)
		channel.Add(rows)
		trie.MergeChannelKeys(keys, trie.ChannelKeysFrom(ev))
		channelT += time.Since(t0)
		t0 = time.Now()
		names.Add(trie.NameRowsFrom(ev))
		namesT += time.Since(t0)
		t0 = time.Now()
		uris.Add(trie.URIRowsFrom(ev))
		urisT += time.Since(t0)
		viewAdds += time.Since(t0)

		for i := range ev {
			ev[i].Value = nil
		}
		events += len(ev)
	}

	total := readEvents + fillValues + restoreSpend + viewAdds
	t.Logf("store=%s ranges=%d events=%d", store, len(ranges), events)
	t.Logf("read_events=%s (%.1f%%)", readEvents, pct(readEvents, total))
	t.Logf("fill_values=%s (%.1f%%)", fillValues, pct(fillValues, total))
	t.Logf("restore_spend=%s (%.1f%%)", restoreSpend, pct(restoreSpend, total))
	t.Logf("view_adds=%s (%.1f%%)", viewAdds, pct(viewAdds, total))
	t.Logf("per_view content=%s token=%s channel=%s names=%s uris=%s",
		contentT, tokenT, channelT, namesT, urisT)
	t.Logf("walk_verified_ranges=%s (excluded from total)", walk)
	var _ []chain.Event
}

func pct(d, total time.Duration) float64 {
	if total == 0 {
		return 0
	}
	return float64(d) / float64(total) * 100
}
