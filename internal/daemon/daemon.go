// Package daemon runs the scan loop: follow the source tip, write one range
// at a time, verify each written range, and stop cleanly on signal.
package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/lbryio/lbcd/claimtrie"
	"github.com/lbryio/lbcd/claimtrie/change"
	"github.com/lbryio/lbcd/wire"
	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/config"
	"go.lumeweb.com/lbry-claimer/internal/index"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/source"
	"go.lumeweb.com/lbry-claimer/internal/targets"
	"go.lumeweb.com/lbry-claimer/internal/trie"
	"go.uber.org/zap"
)

// errTrieCommit marks a failure inside the trie commit window in step. Such a
// failure is fatal to the run instead of retried: see the commit loop there.
var errTrieCommit = errors.New("trie commit failed")

// Runner owns the loop. It is safe to run once; it is not safe to run twice
// at the same time against the same output directory.
type Runner struct {
	cfg  *config.Config
	log  *zap.Logger
	src  source.BlockSource
	scan *scan.Scanner
	// events is the verified coverage below next, held for the index rewrite.
	// It carries no raw values: content rows are derived per range from
	// values.bin at seed and view time.
	events []chain.Event
	// written holds the ranges committed during this run. A failed attempt can
	// consume spend state for claims those ranges created, and they exist on
	// disk but not in the startup range list, so reseeding must include them.
	written     []scan.Range
	lastTipHash string
	// contentShards accumulates the decoded pointer rows per slot over every
	// verified event: startup seeds it from the coverage and each range adds only
	// that range's rows, so a checkpoint commits only the slots those rows touch
	// instead of re-processing the whole view.
	contentShards *trie.ContentShardSet
	// tokenShards accumulates the decoded token pointer rows per slot over every
	// verified event: startup seeds it from the coverage and each range adds only
	// that range's rows, so a checkpoint commits only the slots those rows touch
	// instead of re-processing the whole view.
	tokenShards *trie.TokenShardSet
	// channelShards accumulates the verified item rows per slot over every
	// verified event: startup seeds it from the coverage and each range adds only
	// that range's verified rows, so a checkpoint commits only the slots those
	// rows touch. Only the signed era carries a channel linkage; earlier eras add
	// nothing.
	channelShards *trie.ChannelShardSet
	// channelKeys maps each certificate claim's display id to the keys it has
	// published, in arrival order, gathered from every verified event so an item
	// signed by a certificate claimed in an earlier range still verifies.
	channelKeys map[string][]trie.ChannelKey
	// nameShards accumulates the directory rows over every verified event: startup
	// seeds it from the coverage and each range adds only that range's rows. The
	// layout is position-global, so a checkpoint commits the directory bound to its
	// state, skipping chunk files whose bytes are unchanged.
	nameShards *trie.NameShardSet
	// uriShards accumulates the uri pointer rows over every verified event: startup
	// seeds it from the coverage and each range adds only that range's rows. The url
	// is opaque -- stored exactly as decoded, matched exactly on lookup.
	uriShards *trie.UriShardSet
	// ct is the claim trie committed to after each range; ext tracks the
	// unspent claim outputs its extractor needs across restarts. Both are set
	// by openTrie before the scan loop starts.
	ct  *claimtrie.ClaimTrie
	ext *trie.Extractor
	// winners is the current winning claim per name, refreshed from the trie
	// after each range commits and rewritten into the trie directory beside
	// the checkpoint. cp is the checkpoint the on-disk state was validated
	// against; a nil cp means a cold start with no coverage to reconcile.
	winners map[string]trie.Winner
	cp      *trie.Checkpoint
	// targets are the declared shipping destinations, built once at start and
	// set up before the loop; each keeps its ledger outside the store.
	targets []targets.Target
	// ledgers caches one open ledger per target so a long run parses each
	// shipped history once instead of once per range.
	ledgers map[string]*targets.FileLedger
}

func New(cfg *config.Config, log *zap.Logger, src source.BlockSource) *Runner {
	return &Runner{cfg: cfg, log: log, src: src, scan: func() *scan.Scanner {
		sc := scan.New(src)
		sc.FetchConcurrency = int(cfg.Scan.FetchConcurrency)
		return sc
	}(), winners: map[string]trie.Winner{}}
}

// Source builds the block source described by the config.
func Source(cfg *config.Config) (source.BlockSource, error) {
	switch cfg.Source.Type {
	case "", "mempool":
		c := source.NewMempool(cfg.Source.BaseURL)
		c.Retries = cfg.Source.Retries
		return c, nil
	case "fixture":
		return source.NewFixture(cfg.Source.Dir)
	default:
		return nil, fmt.Errorf("source.type: unsupported %q", cfg.Source.Type)
	}
}

// address is where the daemon reads blocks from: the fixture directory, or the
// endpoint it queries. The source type alone named the API style and not the
// explorer, so the log line said nothing about which host was queried.
func (r *Runner) address() string {
	if r.cfg.Source.Type == "fixture" {
		return r.cfg.Source.Dir
	}
	return r.cfg.Source.BaseURL
}

// Run blocks until ctx is cancelled. It returns nil on a clean stop and an
// error only when the loop itself failed.
func (r *Runner) Run(ctx context.Context) error {
	ranges, err := scan.VerifiedRanges(r.cfg.Store.Dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read output directory: %w", err)
	}
	// VerifiedRanges skips directories that do not verify, so a deleted or
	// corrupted middle range would otherwise let the daemon resume from the
	// last surviving range and quietly extend a broken chain.
	//
	// With scan.floor set the check also requires the chain to begin at that
	// height, so losing the first range directory stops the daemon rather than
	// letting it resume above the recorded floor.
	if len(ranges) > 0 {
		var err error
		if r.cfg.Scan.Floor >= 0 {
			_, err = scan.VerifyChainFloor(r.cfg.Store.Dir, r.cfg.Scan.Floor)
		} else {
			_, err = scan.VerifyChain(r.cfg.Store.Dir)
		}
		if err != nil {
			return fmt.Errorf("existing output is not a chain: %w", err)
		}
	}
	next, err := r.startHeight(ctx, ranges)
	if err != nil {
		return err
	}
	// The reader-facing views are seeded inside seed() from the same read that
	// builds spend state, so every verified range is parsed once per start.
	r.initViewState()
	cp, _ := trie.LoadCheckpoint(trie.CheckpointPath(trie.Dir(r.cfg.Store.Dir)))
	if err := r.seed(ranges, next, cp); err != nil {
		return err
	}
	// Register the close before openTrie: a failure inside openTrie can leave
	// an opened claim trie behind, and without the defer its repositories stay
	// held.
	defer func() {
		if r.ct != nil {
			r.ct.Close() // persists trie state; later calls would be undefined
		}
	}()
	if err := r.openTrie(ctx, ranges); err != nil {
		return err
	}
	if err := r.reconcileWinners(ranges); err != nil {
		return err
	}
	if err := r.reconcileWinnersShards(ranges); err != nil {
		return err
	}
	if err := r.reconcileEntities(ranges); err != nil {
		return err
	}
	if err := r.reconcileEntityShards(ranges); err != nil {
		return err
	}
	if err := r.reconcileContentShards(ranges); err != nil {
		return err
	}
	if err := r.reconcileTokenShards(ranges); err != nil {
		return err
	}
	if err := r.reconcileChannelShards(ranges); err != nil {
		return err
	}
	if err := r.reconcileNameShards(ranges); err != nil {
		return err
	}
	if err := r.reconcileURIShards(ranges); err != nil {
		return err
	}
	if err := r.openTargets(ctx); err != nil {
		return err
	}
	if err := r.reshipPending(ctx, ranges); err != nil {
		return err
	}
	r.log.Info("daemon started",
		zap.String("source", r.cfg.Source.Type),
		zap.String("address", r.address()),
		zap.Int64("next_height", next),
		zap.String("store_dir", r.cfg.Store.Dir),
		zap.Duration("poll", time.Duration(r.cfg.Scan.Poll)*time.Second),
		zap.Int64("trie_height", int64(r.ct.Height())),
	)

	ticker := time.NewTicker(time.Duration(r.cfg.Scan.Poll) * time.Second)
	defer ticker.Stop()

	for {
		if err := r.step(ctx, &next); err != nil {
			if errors.Is(err, context.Canceled) {
				r.log.Info("daemon stopped", zap.Int64("next_height", next))
				return nil
			}
			if errors.Is(err, errTrieCommit) {
				// The trie holds what the failed attempt appended; an in-process
				// retry would append those blocks again and lose spends whose
				// outputs the attempt already consumed. The checkpoint stays
				// stale, so the next start rebuilds from verified coverage.
				r.log.Error("trie commit failed; stopping", zap.Int64("next_height", next), zap.Error(err))
				return err
			}
			// A failed range must not skip blocks. Log and retry the same
			// height on the next tick.
			r.log.Error("scan range failed", zap.Int64("height", next), zap.Error(err))
			// The failed attempt may have consumed spend state for claims from
			// before the range; re-seed from verified coverage on disk so the
			// retry starts from the same state the first attempt did. Replay is
			// idempotent.
			for _, rg := range append(ranges, r.written...) {
				if rg.To >= next {
					continue
				}
				ev, err := scan.ReadEvents(rg.Dir)
				if err != nil {
					r.log.Error("reseed failed", zap.String("dir", rg.Dir), zap.Error(err))
					return err
				}
				r.scan.Seed(ev)
			}
		}
		select {
		case <-ctx.Done():
			r.log.Info("daemon stopped", zap.Int64("next_height", next))
			return nil
		case <-ticker.C:
		}
	}
}

// viewsBound reports whether every reader-facing manifest binds to the given
// checkpoint. A single stale or missing view forces the replay path so the sets
// are never a mix of loaded and folded state.
func viewsBound(dir string, cp *trie.Checkpoint) bool {
	if cp == nil {
		return false
	}
	return trie.ContentShardsBound(dir, cp.Height, cp.TrieHeight, cp.Hash) &&
		trie.UriShardsBound(dir, cp.Height, cp.TrieHeight, cp.Hash) &&
		trie.TokenShardsBound(dir, cp.Height, cp.TrieHeight, cp.Hash) &&
		trie.ChannelShardsBound(dir, cp.Height, cp.TrieHeight, cp.Hash) &&
		trie.NameShardsBound(dir, cp.Height, cp.TrieHeight, cp.Hash)
}

// initViewState allocates the reader-facing view sets that seed() fills. Run
// calls it before seeding so every start builds them through one path.
func (r *Runner) initViewState() {
	r.contentShards = trie.NewContentShardSet()
	r.tokenShards = trie.NewTokenShardSet()
	r.channelShards = trie.NewChannelShardSet()
	r.nameShards = trie.NewNameShardSet()
	r.uriShards = trie.NewUriShardSet()
	r.channelKeys = make(map[string][]trie.ChannelKey)
}

// seed replays the events of every verified range below next into the spend
// index, so a spend of a claim created earlier still resolves. Each range is
// replayed from its own file and released; only the value-free coverage the
// index rewrite needs is retained.
//
// When every reader-facing manifest binds to cp, the view sets are loaded from
// their committed shard state instead of folded from replayed events, and rows
// are added only for ranges past the checkpoint. The spend index and channel
// keys still gather from every range: keys derive from raw values across all
// coverage, and the spend state is not part of the shard files.
func (r *Runner) seed(ranges []scan.Range, next int64, cp *trie.Checkpoint) error {
	if next <= 1 || len(ranges) == 0 {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	loaded := viewsBound(dir, cp)
	if loaded {
		content, err := trie.LoadContentShards(dir)
		if err != nil {
			return fmt.Errorf("load content shards: %w", err)
		}
		uri, err := trie.LoadUriShards(dir)
		if err != nil {
			return fmt.Errorf("load uri shards: %w", err)
		}
		token, err := trie.LoadTokenShards(dir)
		if err != nil {
			return fmt.Errorf("load token shards: %w", err)
		}
		channel, err := trie.LoadChannelShards(dir)
		if err != nil {
			return fmt.Errorf("load channel shards: %w", err)
		}
		names, err := trie.LoadNameShards(dir)
		if err != nil {
			return fmt.Errorf("load name shards: %w", err)
		}
		r.contentShards, r.uriShards = content, uri
		r.tokenShards, r.channelShards, r.nameShards = token, channel, names
	}
	total := 0
	for _, rg := range ranges {
		if rg.To >= next {
			continue
		}
		ev, err := scan.ReadEvents(rg.Dir)
		if err != nil {
			return fmt.Errorf("seed %s: %w", rg.Dir, err)
		}
		// Values are refilled per range for the views and dropped with this
		// slice, so no coverage-sized value copy lives in memory. Channel keys
		// gather as each range seeds: an item verifies against a certificate
		// published at or before its height, so ranges in log order see every
		// key their items can use.
		if err := scan.FillEventValues(rg.Dir, ev); err != nil {
			return fmt.Errorf("seed values %s: %w", rg.Dir, err)
		}
		r.scan.Seed(ev)
		trie.MergeChannelKeys(r.channelKeys, trie.ChannelKeysFrom(ev))
		// Loaded sets already hold every row at or below the checkpoint; adding
		// replayed rows for those ranges would rewrite slots that are committed.
		if !loaded || rg.From > cp.Height {
			r.contentShards.Add(trie.ContentRowsFrom(ev))
			r.tokenShards.Add(trie.TokenRowsFrom(ev))
			seedRows, _ := trie.ChannelRowsFrom(ev, r.channelKeys)
			r.channelShards.Add(seedRows)
			r.nameShards.Add(trie.NameRowsFrom(ev))
			r.uriShards.Add(trie.URIRowsFrom(ev))
		}
		for i := range ev {
			ev[i].Value = nil
		}
		r.events = append(r.events, ev...)
		total += len(ev)
	}
	r.log.Info("seeded spend state", zap.Int("events", total), zap.Int64("before_height", next))
	// The index is derived from the verified event log, so a manifest that
	// already covers exactly the events seeded here needs no rewrite. Skipping
	// the start-up rewrite keeps restart cost proportional to new ranges.
	var topHeight int64
	for i := range r.events {
		if r.events[i].Height > topHeight {
			topHeight = r.events[i].Height
		}
	}
	if indexCurrent(index.Dir(r.cfg.Store.Dir), topHeight, len(r.events)) {
		r.log.Info("index current; skip start-up rewrite",
			zap.Int64("to", topHeight), zap.Int("events", len(r.events)))
		return nil
	}
	return r.writeIndex()
}

// indexCurrent reports whether the on-disk index manifest already describes the
// given coverage: same format, same highest event height, same event count. A
// mismatch means the index is stale or absent and must be rebuilt.
func indexCurrent(dir string, topHeight int64, events int) bool {
	raw, err := os.ReadFile(index.ManifestPath(dir))
	if err != nil {
		return false
	}
	var m index.Manifest
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	if m.Format != index.Format || m.To != topHeight || m.EventCount != events {
		return false
	}
	// The manifest records which view files the last write produced. A recorded
	// file that is gone means the store lost view data the manifest still claims,
	// so the rewrite path must come back; presence alone is what this gate can
	// check cheaply, and content-level verification stays with readers and the
	// next rewrite.
	for _, v := range m.Views {
		if _, err := os.Stat(filepath.Join(dir, v.File)); err != nil {
			return false
		}
	}
	return true
}

// writeIndex exports the query views from every verified event accumulated so
// far. The whole index is rewritten after each range; incremental updates are
// deferred until a measurement demands them.
func (r *Runner) writeIndex() error {
	dir := index.Dir(r.cfg.Store.Dir)
	m, err := index.Build(dir, r.events)
	if err != nil {
		return fmt.Errorf("write index: %w", err)
	}
	r.log.Info("index written",
		zap.Int("events", m.EventCount),
		zap.Int64("from", m.From),
		zap.Int64("to", m.To),
		zap.String("dir", dir),
	)
	return nil
}

// step writes every range from next up to the current tip, then waits.
func (r *Runner) step(ctx context.Context, next *int64) error {
	tip, err := r.src.TipHeight(ctx)
	if err != nil {
		return fmt.Errorf("tip height: %w", err)
	}
	if *next > tip {
		// Caught up means the read-facing view state is current, so publish it as
		// one snapshot batch. Per-window byte shipping was rejected by measurement:
		// a 1000-block window dirties about 5.8 GiB of shard slots and index files,
		// which a copy driver would pay per range. A snapshot is published once the
		// chain is caught up, and an unchanged snapshot is skipped by its digest.
		return r.publishViewSnapshot(ctx, int64(r.ct.Height()))
	}
	from := *next
	to := from + r.cfg.Scan.Depth - 1
	if to > tip {
		to = tip
	}

	// The rollback window covers everything up to durability: a failure before
	// the range is written rolls the extractor back exactly. Failures inside
	// the trie commit window after it are fatal to the run instead of retried,
	// because the trie already holds what the failed attempt appended.
	r.ext.Begin()
	var pending [][]change.Change
	r.scan.OnBlock = func(height int64, txs []*wire.MsgTx) error {
		chgs, err := r.ext.ChangesForBlock(txs)
		if err != nil {
			return fmt.Errorf("trie changes for block %d: %w", height, err)
		}
		pending = append(pending, chgs)
		return nil
	}
	res, err := r.scan.Scan(ctx, from, to)
	if err != nil {
		r.ext.Rollback()
		return err
	}
	dir := scan.RangeDir(r.cfg.Store.Dir, from, to)
	m, err := scan.Write(dir, res)
	if err != nil {
		r.ext.Rollback()
		return err
	}
	r.log.Info("range written",
		zap.Int64("from", m.From),
		zap.Int64("to", m.To),
		zap.Int("headers", m.HeaderCount),
		zap.Int("events", m.EventCount),
		zap.Int("txid_blocks", len(res.TxIDBlocks)),
		zap.String("dir", dir),
	)

	if r.cfg.Scan.Verify {
		if _, err := scan.Verify(dir); err != nil {
			r.ext.Rollback()
			return fmt.Errorf("verify %s: %w", dir, err)
		}
		r.log.Info("range verified", zap.String("dir", dir), zap.String("event_root", m.EventRoot))
	}
	r.events = append(r.events, res.Events...)
	r.written = append(r.written, scan.Range{From: m.From, To: m.To, Dir: dir})
	if err := r.writeIndex(); err != nil {
		// The range is already on disk. Drop the unindexed events so a retry
		// of the same height does not duplicate them in the next build.
		r.events = r.events[:len(r.events)-len(res.Events)]
		r.written = r.written[:len(r.written)-1]
		r.ext.Rollback()
		return err
	}
	// The range and its index are durable: commit the trie, one staged block
	// at a time, then save the checkpoint last. A failure anywhere in this
	// window is fatal to the run (errTrieCommit), not retried in-process: the
	// trie already holds what the failed attempt appended, and a retry would
	// append those blocks again while losing spends whose outputs the attempt
	// already consumed from the extractor. The checkpoint stays stale, so the
	// next start sees the height and hash mismatch and rebuilds from verified
	// coverage.
	cpPath := trie.CheckpointPath(trie.Dir(r.cfg.Store.Dir))
	for _, chgs := range pending {
		if err := trie.Apply(r.ct, chgs); err != nil {
			return fmt.Errorf("%w: apply trie changes: %w", errTrieCommit, err)
		}
		if err := r.ct.AppendBlock(false); err != nil {
			return fmt.Errorf("%w: append trie block: %w", errTrieCommit, err)
		}
	}
	// The checkpoint below may only claim trie state that is durable. lbcd
	// persists the trie on Close or an explicit flush, so without a flush here a
	// hard kill leaves the persisted trie behind the checkpoint and every start
	// falls to a rebuild. Flushing per range keeps that class unreachable.
	r.ct.FlushToDisk()
	if err := trie.SaveCheckpointUTXOs(cpPath, m.To, int64(r.ct.Height()), res.TipHash(), r.ext.UnspentUTXOs()); err != nil {
		return fmt.Errorf("%w: save trie checkpoint: %w", errTrieCommit, err)
	}

	// The checkpoint is durable. Refresh the winner view for every name this
	// range touched — the trie now holds the range's changes — and rewrite the
	// file bound to it. A failure here is fatal like the rest of the commit
	// window: the checkpoint already advanced, so an in-process retry would
	// append the range's blocks again. A stale or missing winners file is
	// rebuilt from verified coverage at the next start.
	if err := r.refreshWinners(pending); err != nil {
		return fmt.Errorf("%w: refresh winners: %w", errTrieCommit, err)
	}
	if _, err := r.writeWinners(m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write winners: %w", errTrieCommit, err)
	}
	// The reader-facing shard projection derives from the same winner map this
	// range just refreshed and follows the same window; a failure here is fatal
	// like the rest of the commit window.
	if _, err := r.writeWinnersShards(m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write winners shards: %w", errTrieCommit, err)
	}
	// The entity view and its reader-facing shard projection derive from the
	// same verified events and winner map this range just committed; grouping
	// happens once for both outputs. A failure here is fatal like the rest of
	// the commit window.
	if _, _, err := r.writeEntityViews(m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write entity views: %w", errTrieCommit, err)
	}
	// The content view is a pointer index, not another copy of the records:
	// each content hash maps to the claim that declares it. This range's rows
	// join the cached slot set here -- hashed once, at the only durability
	// boundary -- and the commit rewrites only the slots those rows touch; a
	// failure here is fatal like the rest of the commit window.
	r.contentShards.Add(trie.ContentRowsFrom(res.Events))
	if _, err := r.writeContentShards(m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write content shards: %w", errTrieCommit, err)
	}
	// The token view is an alias index of the words and tags claims carry, so
	// readers can find a claim by what it says rather than by name or content
	// hash. This range's rows join the cached slot set here -- hashed once, at the
	// only durability boundary -- and the commit rewrites only the slots those rows
	// touch; a failure here is fatal like the rest of the commit window.
	r.tokenShards.Add(trie.TokenRowsFrom(res.Events))
	if _, err := r.writeTokenShards(m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write token shards: %w", errTrieCommit, err)
	}
	// The channel directory lists a channel's items by the channel claim ID its
	// signed values carry, so readers can walk a channel without scanning names.
	// Each row must verify against its certificate's key: gather this range's
	// certificates into the cumulative map first, then add only the verified rows
	// to the cached slot set -- hashed once, at the only durability boundary --
	// and the commit rewrites only the slots those rows touch; a failure here is
	// fatal like the rest of the commit window. Only the signed era contributes:
	// pre-envelope values name no channel.
	trie.MergeChannelKeys(r.channelKeys, trie.ChannelKeysFrom(res.Events))
	rows, st := trie.ChannelRowsFrom(res.Events, r.channelKeys)
	r.log.Info("channel verification",
		zap.Int("signed", st.Signed),
		zap.Int("verified", st.Verified),
		zap.Int("failed", st.Failed),
		zap.Int("unknown_key", st.UnknownKey),
		zap.Int("bad_outpoint", st.BadOutpoint))
	r.channelShards.Add(rows)
	if _, err := r.writeChannelShards(m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write channel shards: %w", errTrieCommit, err)
	}
	// The name directory lists every claim under its name, so readers can browse and
	// autocomplete without scanning the event log. This range's rows join the cached
	// row set here -- the layout is position-global, so the commit re-packs the
	// directory and skips chunk files whose bytes are unchanged; a failure here is
	// fatal like the rest of the commit window.
	r.nameShards.Add(trie.NameRowsFrom(res.Events))
	if _, err := r.writeNameShards(m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write name shards: %w", errTrieCommit, err)
	}
	// The uri view lets readers resolve a source url straight to the claim that
	// carries it. This range's rows join the cached slot set here; a failure is fatal
	// like the rest of the commit window.
	r.uriShards.Add(trie.URIRowsFrom(res.Events))
	if _, err := r.writeURIShards(m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write uri shards: %w", errTrieCommit, err)
	}
	// Shipping reads only what is durable above. A target's ledger keeps its
	// progress outside the store, and a failure here is fatal like the rest of
	// the commit window: the range is committed either way.
	if err := r.shipRange(ctx, from, to, res.TipHash()); err != nil {
		return fmt.Errorf("%w: ship range: %w", errTrieCommit, err)
	}
	r.lastTipHash = res.TipHash()

	*next = m.To + 1
	return nil
}

// startHeight resolves where the daemon begins. An explicit start is honoured
// only when no later verified range exists; otherwise the daemon resumes from
// the last verified range so restarts are idempotent. A cold start begins at
// genesis. A mid-history start with no verified predecessor is refused: the
// spend state for earlier claims would be missing and those spends would
// silently vanish from the event log.
func (r *Runner) startHeight(ctx context.Context, ranges []scan.Range) (int64, error) {
	auto := int64(-1)
	if r.cfg.Scan.Start >= 0 {
		auto = r.cfg.Scan.Start
	}
	var last int64 = -1
	if n := len(ranges); n > 0 {
		last = ranges[n-1].To
	}
	if last >= 0 {
		if last+1 > auto {
			auto = last + 1
		} else if auto < 0 {
			auto = last + 1
		}
	}
	if auto < 0 {
		// Cold start. Depth is the size of one range, not an offset back from
		// the tip. Beginning near the tip with no verified range below it would
		// drop every spend of a claim created earlier, so genesis is the only
		// sound place to begin. Computing tip-Depth+1 here made the default
		// configuration refuse to start at all.
		_ = ctx
		auto = 1
	}
	if err := scan.RequireStart(auto, last, r.cfg.Source.Type == "fixture"); err != nil {
		return 0, err
	}
	return auto, nil
}

// openTrie opens the claim trie state for the verified coverage. With no
// ranges it starts empty, discarding any state left by an earlier history that
// has no ranges to tie it to. With ranges it needs a checkpoint whose height and
// tip hash match the last verified range — the hash rejects a checkpoint left
// by a different chain history at the same heights; the trie is then validated
// against that checkpoint: a crash can leave it ahead, which ResetHeight
// rewinds, or behind, which forces a rebuild, because the trie repositories and
// the checkpoint are not written in a coordinated order. Missing, unreadable,
// or mismatched state is rebuilt by re-fetching every block of the coverage and
// feeding only the trie, so an archive written before this state existed
// recovers without a wipe. Winners are only as complete as the coverage: a
// floored archive's trie starts at its floor, like its event log.
func (r *Runner) openTrie(ctx context.Context, ranges []scan.Range) error {
	dir := trie.Dir(r.cfg.Store.Dir)
	cpPath := trie.CheckpointPath(dir)

	if len(ranges) == 0 {
		// No verified coverage: state on disk belongs to an earlier history and
		// cannot be trusted against ranges that do not exist. Start empty.
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("clear orphan claim trie directory: %w", err)
		}
		ct, err := trie.Open(dir)
		if err != nil {
			return fmt.Errorf("open claim trie: %w", err)
		}
		r.ct, r.ext = ct, trie.NewExtractor()
		return nil
	}

	lastRange := ranges[len(ranges)-1]
	last := lastRange.To

	var reason string
	if cp, cpErr := trie.LoadCheckpoint(cpPath); cpErr == nil && cp.Height == last && cp.Hash == lastRange.Manifest.TipHash {
		ct, err := trie.Open(dir)
		switch {
		case err != nil:
			reason = fmt.Sprintf("open claim trie: %v", err)
		case int64(ct.Height()) > cp.TrieHeight:
			r.log.Warn("claimtrie is ahead of its checkpoint; rewinding",
				zap.Int32("trie_height", ct.Height()),
				zap.Int64("checkpoint_height", cp.TrieHeight))
			if err := ct.ResetHeight(int32(cp.TrieHeight)); err != nil {
				ct.Close()
				reason = fmt.Sprintf("rewind claim trie: %v", err)
			} else {
				ext := trie.NewExtractor()
				ext.LoadUTXOs(cp.UTXOs)
				r.ct, r.ext, r.cp = ct, ext, cp
				return nil
			}
		case int64(ct.Height()) < cp.TrieHeight:
			// The trie repositories and the checkpoint are not written in a
			// coordinated order, so a crash can leave the trie shorter than its
			// checkpoint. Rebuild rather than abort: the recovery below replays
			// exactly this coverage.
			h := ct.Height()
			ct.Close()
			reason = fmt.Sprintf("claimtrie height %d is behind checkpoint %d", h, cp.TrieHeight)
		default:
			ext := trie.NewExtractor()
			ext.LoadUTXOs(cp.UTXOs)
			r.ct, r.ext, r.cp = ct, ext, cp
			return nil
		}
	} else {
		switch {
		case cpErr != nil && !errors.Is(cpErr, os.ErrNotExist):
			reason = fmt.Sprintf("checkpoint unreadable: %v", cpErr)
		case errors.Is(cpErr, os.ErrNotExist):
			reason = "checkpoint missing"
		case cp.Height != last:
			reason = fmt.Sprintf("checkpoint height %d does not match last verified range %d", cp.Height, last)
		default:
			reason = fmt.Sprintf("checkpoint hash %s does not match last verified range tip %s", cp.Hash, lastRange.Manifest.TipHash)
		}
	}
	// A checkpoint that binds to a verified range boundary is a valid prefix of
	// the chain: the trie state behind it can be kept and only the ranges past
	// it replayed. That turns a kill inside a commit window from a full replay
	// into a tail replay, which is bounded by the windows written after the last
	// checkpoint. Anything the heal cannot trust falls through to the rebuild.
	if cp, cpErr := trie.LoadCheckpoint(cpPath); cpErr == nil && cp.Height < last {
		idx := -1
		for i, rng := range ranges {
			if rng.To == cp.Height {
				idx = i
				break
			}
		}
		if idx >= 0 && idx < len(ranges)-1 && ranges[idx].Manifest.TipHash == cp.Hash {
			if err := r.healTrie(ctx, dir, cpPath, ranges[idx+1:], cp); err == nil {
				return nil
			} else {
				r.log.Warn("claimtrie heal failed; rebuilding",
					zap.String("reason", err.Error()), zap.String("previous", reason))
			}
		}
	}
	r.log.Warn("claimtrie state unusable; rebuilding from verified coverage",
		zap.String("reason", reason),
		zap.Int64("from", ranges[0].From),
		zap.Int64("to", last))
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("clear claim trie directory: %w", err)
	}
	ct, err := trie.Open(dir)
	if err != nil {
		return fmt.Errorf("open claim trie: %w", err)
	}
	r.ct = ct
	ext := trie.ForRebuild()
	// Rebuild replays verified coverage through the same bounded-concurrency
	// scan path the loop uses, so a rebuild over tens of thousands of blocks
	// fetches in windows instead of one request per block.
	sc := scan.New(r.src)
	sc.FetchConcurrency = int(r.cfg.Scan.FetchConcurrency)
	sc.OnBlock = func(height int64, txs []*wire.MsgTx) error {
		chgs, err := ext.ChangesForBlock(txs)
		if err != nil {
			return fmt.Errorf("rebuild claimtrie changes for block %d: %w", height, err)
		}
		if err := trie.Apply(ct, chgs); err != nil {
			return fmt.Errorf("rebuild claimtrie apply at block %d: %w", height, err)
		}
		if err := ct.AppendBlock(false); err != nil {
			return fmt.Errorf("rebuild claimtrie append block %d: %w", height, err)
		}
		return nil
	}
	var lastHash string
	for _, rng := range ranges {
		if _, err := sc.Scan(ctx, rng.From, rng.To); err != nil {
			return fmt.Errorf("rebuild claimtrie %d-%d: %w", rng.From, rng.To, err)
		}
		// The range manifest already carries the tip hash; reading it off the
		// scan result would retain every header the rebuild discards.
		lastHash = rng.Manifest.TipHash
	}
	newCp := trie.Checkpoint{
		Height:     last,
		TrieHeight: int64(ct.Height()),
		Hash:       lastHash,
		UTXOs:      ext.UnspentUTXOs(),
	}
	ct.FlushToDisk()
	if err := trie.SaveCheckpointUTXOs(cpPath, newCp.Height, newCp.TrieHeight, newCp.Hash, newCp.UTXOs); err != nil {
		return fmt.Errorf("save rebuilt checkpoint: %w", err)
	}
	// The in-memory checkpoint keeps no UTXO copy: the set lives in the
	// extractor that takes ownership below, and bounds checks read height and
	// hash only.
	newCp.UTXOs = nil
	r.cp = &newCp
	// The rebuild extractor suppressed undo records to bound memory during
	// replay. Scanning needs them: a failed range rolls back so the retry starts
	// from the state the attempt began with. Swap in a recording extractor
	// holding the same unspent set.
	r.ext = trie.NewExtractor()
	r.ext.AdoptUTXOs(ext.UnspentUTXOs())
	r.log.Info("claimtrie rebuilt",
		zap.Int64("from", ranges[0].From),
		zap.Int64("to", last),
		zap.Int64("trie_height", int64(ct.Height())))
	return nil
}

// healTrie keeps the claim trie state behind a checkpoint that binds to a
// verified range boundary and replays only the ranges past it. The recording
// extractor keeps undo records so a failed tail range rolls back; the tail is
// bounded by the windows written after the last checkpoint, not by coverage.
func (r *Runner) healTrie(ctx context.Context, dir, cpPath string, tail []scan.Range, cp *trie.Checkpoint) error {
	ct, err := trie.Open(dir)
	if err != nil {
		return fmt.Errorf("open claim trie: %w", err)
	}
	switch {
	case int64(ct.Height()) > cp.TrieHeight:
		if err := ct.ResetHeight(int32(cp.TrieHeight)); err != nil {
			ct.Close()
			return fmt.Errorf("rewind claim trie: %w", err)
		}
	case int64(ct.Height()) < cp.TrieHeight:
		ct.Close()
		return fmt.Errorf("claimtrie height %d is behind checkpoint %d", ct.Height(), cp.TrieHeight)
	}
	ext := trie.NewExtractor()
	ext.LoadUTXOs(cp.UTXOs)
	sc := scan.New(r.src)
	sc.FetchConcurrency = int(r.cfg.Scan.FetchConcurrency)
	sc.OnBlock = func(height int64, txs []*wire.MsgTx) error {
		chgs, err := ext.ChangesForBlock(txs)
		if err != nil {
			return fmt.Errorf("heal claimtrie changes for block %d: %w", height, err)
		}
		if err := trie.Apply(ct, chgs); err != nil {
			return fmt.Errorf("heal claimtrie apply at block %d: %w", height, err)
		}
		if err := ct.AppendBlock(false); err != nil {
			return fmt.Errorf("heal claimtrie append block %d: %w", height, err)
		}
		return nil
	}
	lastRng := tail[len(tail)-1]
	for _, rng := range tail {
		if _, err := sc.Scan(ctx, rng.From, rng.To); err != nil {
			ct.Close()
			return fmt.Errorf("heal claimtrie %d-%d: %w", rng.From, rng.To, err)
		}
	}
	newCp := trie.Checkpoint{
		Height:     lastRng.To,
		TrieHeight: int64(ct.Height()),
		Hash:       lastRng.Manifest.TipHash,
		UTXOs:      ext.UnspentUTXOs(),
	}
	ct.FlushToDisk()
	if err := trie.SaveCheckpointUTXOs(cpPath, newCp.Height, newCp.TrieHeight, newCp.Hash, newCp.UTXOs); err != nil {
		ct.Close()
		return fmt.Errorf("save healed checkpoint: %w", err)
	}
	// The in-memory checkpoint keeps no UTXO copy: the set lives in the
	// extractor that takes ownership below, and bounds checks read height and
	// hash only.
	newCp.UTXOs = nil
	r.ct, r.ext, r.cp = ct, ext, &newCp
	r.log.Info("claimtrie healed from checkpoint",
		zap.Int64("from", cp.Height+1),
		zap.Int64("to", lastRng.To),
		zap.Int64("trie_height", int64(ct.Height())))
	return nil
}

// reconcileWinners makes the in-memory winner map match the trie state on disk
// before the loop starts. When the winners file is bound to the current
// checkpoint it is loaded as-is; when it is missing, corrupt, or stale the map
// is rebuilt by reading every verified event's name back through the trie, and
// the file is rewritten immediately so an idle daemon still exports it. A cold
// start has neither state nor coverage to reconcile against; its first range
// write produces the file.
func (r *Runner) reconcileWinners(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	winners, m, err := trie.LoadWinners(dir)
	if err == nil && m.Height == r.cp.Height && m.TrieHeight == r.cp.TrieHeight && m.TipHash == r.cp.Hash {
		r.winners = winners
		r.log.Info("winners loaded", zap.Int("names", len(winners)))
		return nil
	}

	var reason string
	if err == nil {
		reason = fmt.Sprintf("winners bound to height %d trie height %d, checkpoint is %d/%d",
			m.Height, m.TrieHeight, r.cp.Height, r.cp.TrieHeight)
	} else {
		reason = fmt.Sprintf("winners unreadable: %v", err)
	}
	r.log.Warn("winners state unusable; rebuilding from verified coverage", zap.String("reason", reason))

	names := make(map[string]struct{})
	for _, ev := range r.events {
		if ev.Name != "" {
			names[ev.Name] = struct{}{}
		}
	}
	height := r.ct.Height()
	rebuilt := make(map[string]trie.Winner, len(names))
	for name := range names {
		tn, err := r.ct.NodeAt(height, []byte(name))
		if err != nil {
			return fmt.Errorf("winners rebuild node for %q: %w", name, err)
		}
		if w, ok := trie.WinnerOf(name, tn); ok {
			rebuilt[name] = w
		}
	}
	r.winners = rebuilt

	last := ranges[len(ranges)-1]
	_, err = r.writeWinners(last.To, last.Manifest.TipHash)
	return err
}

// refreshWinners reads back the trie node for every name this range's changes
// touched and updates or drops its winner. Names come from claim scripts, the
// same bytes the trie indexes by; a name with no active best claim leaves no
// winner and drops out of the map. A name the trie has never seen yields no
// node, which is not an error.
func (r *Runner) refreshWinners(pending [][]change.Change) error {
	seen := make(map[string]struct{})
	for _, chgs := range pending {
		for _, chg := range chgs {
			if len(chg.Name) > 0 {
				seen[string(chg.Name)] = struct{}{}
			}
		}
	}
	height := r.ct.Height()
	for name := range seen {
		tn, err := r.ct.NodeAt(height, []byte(name))
		if err != nil {
			return fmt.Errorf("node at %d for %q: %w", height, name, err)
		}
		if w, ok := trie.WinnerOf(name, tn); ok {
			r.winners[name] = w
		} else {
			delete(r.winners, name)
		}
	}
	return nil
}

// writeWinners rewrites winners.jsonl and its manifest bound to the current
// checkpoint state. Callers sit at a durability boundary: after a range's
// checkpoint is saved, or after a reconcile rebuilt the view from coverage.
func (r *Runner) writeWinners(height int64, tipHash string) (*trie.WinnersManifest, error) {
	m, err := trie.WriteWinners(trie.Dir(r.cfg.Store.Dir), r.winners, height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("write winners: %w", err)
	}
	r.log.Info("winners written", zap.Int("names", m.Count), zap.Int64("height", m.Height))
	return m, nil
}

// reconcileWinnersShards makes the sharded winner view match the trie state on
// disk before the loop starts. When the shard manifest is bound to the current
// checkpoint it is left as-is; when it is missing or stale the shards are
// rewritten from the winner map reconcileWinners just loaded or rebuilt, so an
// idle daemon still exports them. A cold start has neither state nor coverage
// to reconcile against; its first range write produces the shards.
func (r *Runner) reconcileWinnersShards(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	if trie.WinnersShardsBound(dir, r.cp.Height, r.cp.TrieHeight, r.cp.Hash) {
		return nil
	}
	r.log.Warn("winners shards state unusable; rebuilding from verified coverage")

	last := ranges[len(ranges)-1]
	_, err := r.writeWinnersShards(last.To, last.Manifest.TipHash)
	return err
}

// writeWinnersShards rewrites the sharded winner view bound to the current
// checkpoint state. Callers sit at a durability boundary: after a range's
// checkpoint is saved, or after a reconcile rebuilt the shards from the winner
// map.
func (r *Runner) writeWinnersShards(height int64, tipHash string) (*trie.ShardManifest, error) {
	m, err := trie.WriteWinnersShards(trie.Dir(r.cfg.Store.Dir), r.winners, height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("write winners shards: %w", err)
	}
	r.log.Info("winner shards written", zap.Int("names", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// reconcileEntities makes the entities file match the trie state on disk
// before the loop starts. When it is bound to the current checkpoint it is
// left as-is; when it is missing, corrupt, or stale it is rebuilt from every
// verified event and the winner map, and rewritten immediately so an idle
// daemon still exports it. A cold start has neither state nor coverage to
// reconcile against; its first range write produces the file.
func (r *Runner) reconcileEntities(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	if trie.EntitiesBound(dir, r.cp.Height, r.cp.TrieHeight, r.cp.Hash) {
		return nil
	}
	r.log.Warn("entities state unusable; rebuilding from verified coverage")

	last := ranges[len(ranges)-1]
	_, err := r.writeEntities(last.To, last.Manifest.TipHash)
	return err
}

// writeEntities rewrites entities.jsonl and its manifest bound to the current
// checkpoint state. Callers sit at a durability boundary: after a range's
// checkpoint is saved, or after a reconcile rebuilt the view from coverage.
func (r *Runner) writeEntities(height int64, tipHash string) (*trie.EntitiesManifest, error) {
	m, err := trie.WriteEntities(trie.Dir(r.cfg.Store.Dir), r.events, r.winners, height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("write entities: %w", err)
	}
	r.log.Info("entities written", zap.Int("names", m.NameCount), zap.Int("claims", m.ClaimCount), zap.Int64("height", m.Height))
	return m, nil
}

// reconcileEntityShards makes the sharded entity view match the trie state on
// disk before the loop starts. When the shard manifest is bound to the current
// checkpoint it is left as-is; when it is missing or stale the shards are
// rewritten from the verified event coverage and winner map, so an idle daemon
// still exports them. A cold start has neither state nor coverage to reconcile
// against; its first range write produces the shards.
func (r *Runner) reconcileEntityShards(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	if trie.EntityShardsBound(dir, r.cp.Height, r.cp.TrieHeight, r.cp.Hash) {
		return nil
	}
	r.log.Warn("entity shards state unusable; rebuilding from verified coverage")

	last := ranges[len(ranges)-1]
	_, err := r.writeEntityShards(last.To, last.Manifest.TipHash)
	return err
}

// writeEntityShards rewrites the sharded entity view bound to the current
// checkpoint state. Callers sit at a durability boundary: after a range's
// checkpoint is saved, or after a reconcile rebuilt the shards from coverage.
func (r *Runner) writeEntityShards(height int64, tipHash string) (*trie.ShardManifest, error) {
	m, err := trie.WriteEntityShards(trie.Dir(r.cfg.Store.Dir), r.events, r.winners, height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("write entity shards: %w", err)
	}
	r.log.Info("entity shards written", zap.Int("names", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// writeEntityViews groups the verified events once and writes the entity view
// and its shard projection together, bound to the same checkpoint state. The
// commit window uses this; the reconcile paths write the views separately
// because they run once at start.
func (r *Runner) writeEntityViews(height int64, tipHash string) (*trie.EntitiesManifest, *trie.ShardManifest, error) {
	em, sm, err := trie.WriteEntityViews(trie.Dir(r.cfg.Store.Dir), r.events, r.winners, height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, nil, fmt.Errorf("write entity views: %w", err)
	}
	r.log.Info("entity views written", zap.Int("names", em.NameCount), zap.Int("claims", em.ClaimCount), zap.Int("slots", sm.Slots), zap.Int64("height", em.Height))
	return em, sm, nil
}

// reconcileContentShards makes the sharded content view match the trie state on
// disk before the loop starts. When the shard manifest is bound to the current
// checkpoint it is left as-is; when it is missing or stale the shards are
// committed from the slot set seeded from every verified event at startup --
// whose raw values seed() refilled from each range's values.bin -- so an idle
// daemon still exports them. A cold start has neither state nor coverage to
// reconcile against; its first range write produces the shards.
func (r *Runner) reconcileContentShards(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	if trie.ContentShardsBound(dir, r.cp.Height, r.cp.TrieHeight, r.cp.Hash) {
		return nil
	}
	r.log.Warn("content shards state unusable; rebuilding from verified coverage")

	last := ranges[len(ranges)-1]
	_, err := r.writeContentShards(last.To, last.Manifest.TipHash)
	return err
}

// writeContentShards commits the cached slot set bound to the given checkpoint
// state. Callers sit at a durability boundary: after a range's rows have joined
// the set and its checkpoint saved, or after a reconcile committed the seeded
// coverage. Only the slots the set marks dirty are re-committed; the rest keep
// the files already on disk.
func (r *Runner) writeContentShards(height int64, tipHash string) (*trie.ShardManifest, error) {
	m, err := r.contentShards.Write(trie.Dir(r.cfg.Store.Dir), height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("write content shards: %w", err)
	}
	r.log.Info("content shards written", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// reconcileTokenShards makes the sharded token view match the trie state on disk
// before the loop starts. When the shard manifest is bound to the current
// checkpoint it is left as-is; when it is missing or stale the shards are
// committed from the slot set seeded from every verified event at startup --
// whose raw values seed() refilled from each range's values.bin -- so an idle
// daemon still exports them. A cold start has neither state nor coverage to
// reconcile against; its first range write produces the shards.
func (r *Runner) reconcileTokenShards(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	if trie.TokenShardsBound(dir, r.cp.Height, r.cp.TrieHeight, r.cp.Hash) {
		return nil
	}
	r.log.Warn("token shards state unusable; rebuilding from verified coverage")

	last := ranges[len(ranges)-1]
	_, err := r.writeTokenShards(last.To, last.Manifest.TipHash)
	return err
}

// reconcileChannelShards makes the sharded channel view match the checkpoint on
// disk before the loop starts. When the shard manifest is bound to the current
// checkpoint it is left as-is; when it is missing or stale the shards are
// committed from the slot set seeded from every verified event at startup --
// whose raw values seed() refilled from each range's values.bin -- so an idle
// daemon still exports them. A cold start has neither state nor coverage to
// reconcile against; its first range write produces the shards.
func (r *Runner) reconcileChannelShards(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	if trie.ChannelShardsBound(dir, r.cp.Height, r.cp.TrieHeight, r.cp.Hash) {
		return nil
	}
	r.log.Warn("channel shards state unusable; rebuilding from verified coverage")

	last := ranges[len(ranges)-1]
	_, err := r.writeChannelShards(last.To, last.Manifest.TipHash)
	return err
}

// reconcileNameShards commits the seeded name directory when the on-disk state is
// missing or bound to a different checkpoint, mirroring the other views: the rebuild
// derives from the verified coverage already accumulated in r.events.
func (r *Runner) reconcileNameShards(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	if trie.NameShardsBound(dir, r.cp.Height, r.cp.TrieHeight, r.cp.Hash) {
		return nil
	}
	r.log.Warn("name directory state unusable; rebuilding from verified coverage")

	last := ranges[len(ranges)-1]
	_, err := r.writeNameShards(last.To, last.Manifest.TipHash)
	return err
}

// writeTokenShards commits the cached token slot set bound to the given checkpoint
// state. Callers sit at a durability boundary: after a range's rows have joined
// the set and its checkpoint saved, or after a reconcile committed the seeded
// coverage. Only the slots the set marks dirty are re-committed; the rest keep
// the files already on disk.
func (r *Runner) writeTokenShards(height int64, tipHash string) (*trie.ShardManifest, error) {
	m, err := r.tokenShards.Write(trie.Dir(r.cfg.Store.Dir), height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("write token shards: %w", err)
	}
	r.log.Info("token shards written", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// writeChannelShards commits the cached slot set bound to the given checkpoint
// state. Callers sit at a durability boundary: after a range's rows have joined
// the set and its checkpoint saved, or after a reconcile committed the seeded
// coverage. Only the slots the set marks dirty are re-committed; the rest keep
// the files already on disk.
func (r *Runner) writeChannelShards(height int64, tipHash string) (*trie.ShardManifest, error) {
	m, err := r.channelShards.Write(trie.Dir(r.cfg.Store.Dir), height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("write channel shards: %w", err)
	}
	r.log.Info("channel shards written", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// writeNameShards commits the cached name row set bound to the given checkpoint state.
// Callers sit at a durability boundary: after a range's rows have joined the set and
// its checkpoint saved, or after a reconcile committed the seeded coverage. The layout
// is position-global, so the commit re-packs the directory and skips only chunk files
// whose bytes are unchanged.
func (r *Runner) writeNameShards(height int64, tipHash string) (*trie.NameShardsManifest, error) {
	m, err := r.nameShards.Write(trie.Dir(r.cfg.Store.Dir), height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("write name shards: %w", err)
	}
	r.log.Info("name shards written", zap.Int("rows", m.Count), zap.Int("chunks", m.Chunks), zap.Int64("height", m.Height))
	return m, nil
}

// reconcileURIShards commits the seeded uri view when the on-disk state is missing or
// bound to a different checkpoint, mirroring the other views: the rebuild derives from
// the verified coverage already accumulated in r.events.
func (r *Runner) reconcileURIShards(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	if trie.UriShardsBound(dir, r.cp.Height, r.cp.TrieHeight, r.cp.Hash) {
		return nil
	}
	r.log.Warn("uri view state unusable; rebuilding from verified coverage")

	last := ranges[len(ranges)-1]
	_, err := r.writeURIShards(last.To, last.Manifest.TipHash)
	return err
}

// writeURIShards commits the cached uri slot set bound to the given checkpoint state.
// Callers sit at a durability boundary: after a range's rows have joined the set and its
// checkpoint saved, or after a reconcile committed the seeded coverage. Only the slots
// the set marks dirty are re-committed; the rest keep the files already on disk.
func (r *Runner) writeURIShards(height int64, tipHash string) (*trie.ShardManifest, error) {
	m, err := r.uriShards.Write(trie.Dir(r.cfg.Store.Dir), height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("write uri shards: %w", err)
	}
	r.log.Info("uri shards written", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// BuildTargets builds the declared shipping targets from config. A type the
// config already rejected never reaches here; the default arm keeps that true.
func BuildTargets(cfg *config.Config) ([]targets.Target, error) {
	out := make([]targets.Target, 0, len(cfg.Targets))
	for i, tc := range cfg.Targets {
		name := tc.TargetName(i)
		switch tc.Type {
		case "dir":
			out = append(out, targets.NewDir(name, cfg.Store.Dir, tc.Dir))
		case "http":
			out = append(out, targets.NewHTTP(name, cfg.Store.Dir, tc.Dir, tc.Addr))
		default:
			return nil, fmt.Errorf("targets[%d]: unsupported type %q", i, tc.Type)
		}
	}
	return out, nil
}

// openTargets builds the declared targets, runs their setup before the loop
// starts, and starts any server a target wraps. A target that cannot be
// configured ends the run here rather than mid-scan.
func (r *Runner) openTargets(ctx context.Context) error {
	built, err := BuildTargets(r.cfg)
	if err != nil {
		return err
	}
	r.targets = built
	r.ledgers = make(map[string]*targets.FileLedger)
	for _, t := range r.targets {
		if err := t.Setup(ctx, targets.Stdio()); err != nil {
			return fmt.Errorf("configure target %s: %w", t.Name(), err)
		}
		if srv, ok := t.(interface{ Serve(context.Context) error }); ok {
			name := t.Name()
			go func() {
				if err := srv.Serve(ctx); err != nil {
					r.log.Error("target server stopped", zap.String("target", name), zap.Error(err))
				}
			}()
		}
	}
	return nil
}

// shipRange ships one committed range to every declared target. It reads only
// files past the commit window; each target's ledger lives outside the store.
func (r *Runner) shipRange(ctx context.Context, from, to int64, tipHash string) error {
	if len(r.targets) == 0 {
		return nil
	}
	dir := scan.RangeDir(r.cfg.Store.Dir, from, to)
	batch, err := r.buildBatch(dir, from, to, tipHash)
	if err != nil {
		return err
	}
	return r.shipBatch(ctx, batch)
}

// viewSnapshotBatch lists the read-facing view state as logical artifacts: every
// sharded projection file with its manifest, plus the index files. Monolithic view
// files stay out -- a reader verifies slots against manifests, never whole views.
// The batch digest covers every artifact digest in path order, so an unchanged
// snapshot is skipped by the ledger instead of re-shipping identical bytes.
func (r *Runner) viewSnapshotBatch(height int64) (targets.Batch, error) {
	store := filepath.Clean(r.cfg.Store.Dir)
	trieDir := trie.Dir(store)
	var arts []targets.Artifact
	addFile := func(kind targets.ArtifactKind, path string) error {
		digest, size, err := digestFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(store, path)
		if err != nil {
			return err
		}
		arts = append(arts, targets.Artifact{Kind: kind, RelPath: rel, Digest: digest, Size: size})
		return nil
	}
	addDir := func(kind targets.ArtifactKind, dir string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("read view directory %s: %w", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if err := addFile(kind, filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	views := []struct {
		dir      string
		manifest string
	}{
		{trie.WinnersShardsDir(trieDir), trie.WinnersShardsManifestPath(trieDir)},
		{trie.EntityShardsDir(trieDir), trie.EntityShardsManifestPath(trieDir)},
		{trie.ContentShardsDir(trieDir), trie.ContentShardsManifestPath(trieDir)},
		{trie.TokenShardsDir(trieDir), trie.TokenShardsManifestPath(trieDir)},
		{trie.ChannelShardsDir(trieDir), trie.ChannelShardsManifestPath(trieDir)},
		{trie.UriShardsDir(trieDir), trie.UriShardsManifestPath(trieDir)},
	}
	for _, v := range views {
		if _, err := os.Stat(v.manifest); err != nil {
			continue
		}
		if err := addDir(targets.KindShardSlot, v.dir); err != nil {
			return targets.Batch{}, err
		}
		if err := addFile(targets.KindTrieView, v.manifest); err != nil {
			return targets.Batch{}, err
		}
	}
	// The name directory has no slots: its files are globally sorted chunks.
	if _, err := os.Stat(trie.NameShardsManifestPath(trieDir)); err == nil {
		if err := addDir(targets.KindNameChunk, trie.NameShardsDir(trieDir)); err != nil {
			return targets.Batch{}, err
		}
		if err := addFile(targets.KindTrieView, trie.NameShardsManifestPath(trieDir)); err != nil {
			return targets.Batch{}, err
		}
	}
	if err := addDir(targets.KindIndexView, index.Dir(store)); err != nil {
		return targets.Batch{}, err
	}
	sort.Slice(arts, func(i, j int) bool { return arts[i].RelPath < arts[j].RelPath })
	h := sha256.New()
	for _, a := range arts {
		if _, err := io.WriteString(h, a.RelPath+"\t"+a.Digest+"\n"); err != nil {
			return targets.Batch{}, err
		}
	}
	return targets.Batch{Height: height, TipHash: r.lastTipHash, Digest: fmt.Sprintf("%x", h.Sum(nil)), Artifacts: arts}, nil
}

// publishViewSnapshot ships the current view state to every declared target that
// has not already recorded this snapshot's digest. A ship failure is fatal like
// the rest of the commit path: the store stays the source of truth and the ledger
// only records what arrived, so a restart re-publishes from verified coverage.
func (r *Runner) publishViewSnapshot(ctx context.Context, height int64) error {
	if len(r.targets) == 0 {
		return nil
	}
	batch, err := r.viewSnapshotBatch(height)
	if err != nil {
		return fmt.Errorf("%w: view snapshot: %w", errTrieCommit, err)
	}
	for _, t := range r.targets {
		ledger, err := r.ledgerFor(t.Name())
		if err != nil {
			return fmt.Errorf("open ledger %s: %w", t.Name(), err)
		}
		if ledger.Shipped(batch.Digest) {
			continue
		}
		objects, err := t.Plan(batch)
		if err != nil {
			return fmt.Errorf("plan %s: %w", t.Name(), err)
		}
		if err := t.Ship(ctx, batch, objects, ledger); err != nil {
			return fmt.Errorf("ship %s: %w", t.Name(), err)
		}
		r.log.Info("view snapshot shipped", zap.String("target", t.Name()), zap.Int("artifacts", len(batch.Artifacts)))
	}
	return nil
}

// reshipPending ships every verified range a target's ledger has not recorded.
// A ship failure is fatal to the run, so without this pass a destination would
// keep a gap forever after a restart; the store stays the source of truth and
// the ledger only records what arrived.
func (r *Runner) reshipPending(ctx context.Context, ranges []scan.Range) error {
	if len(r.targets) == 0 || len(ranges) == 0 {
		return nil
	}
	for _, t := range r.targets {
		ledger, err := r.ledgerFor(t.Name())
		if err != nil {
			return fmt.Errorf("open ledger %s: %w", t.Name(), err)
		}
		for _, rng := range ranges {
			// The batch digest depends only on manifest.json, so check the
			// ledger before hashing every file: a restart with everything
			// shipped must not re-read the whole store per target.
			digest, err := manifestDigest(rng.Dir)
			if err != nil {
				return err
			}
			if ledger.Shipped(digest) {
				continue
			}
			batch, err := r.buildBatch(rng.Dir, rng.From, rng.To, rng.Manifest.TipHash)
			if err != nil {
				return err
			}
			objects, err := t.Plan(batch)
			if err != nil {
				return fmt.Errorf("plan %s: %w", t.Name(), err)
			}
			if err := t.Ship(ctx, batch, objects, ledger); err != nil {
				return fmt.Errorf("ship %s: %w", t.Name(), err)
			}
			r.log.Info("range reshipped", zap.String("target", t.Name()), zap.Int64("to", rng.To))
		}
	}
	return nil
}

// buildBatch lists one range directory as logical artifacts, named relative to
// a cleaned store dir so an uncleaned configuration cannot nest the mirror.
func (r *Runner) buildBatch(dir string, from, to int64, tipHash string) (targets.Batch, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return targets.Batch{}, fmt.Errorf("read range directory: %w", err)
	}
	cleanStore := filepath.Clean(r.cfg.Store.Dir)
	arts := make([]targets.Artifact, 0, len(entries))
	var manifestDigest string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		digest, size, err := digestFile(path)
		if err != nil {
			return targets.Batch{}, fmt.Errorf("digest %s: %w", e.Name(), err)
		}
		rel, err := filepath.Rel(cleanStore, path)
		if err != nil {
			return targets.Batch{}, fmt.Errorf("relative path %s: %w", e.Name(), err)
		}
		kind := rangeArtifactKind(e.Name())
		if kind == targets.KindRangeManifest {
			manifestDigest = digest
		}
		arts = append(arts, targets.Artifact{Kind: kind, RelPath: rel, Digest: digest, Size: size})
	}
	return targets.Batch{Height: from, To: to, TipHash: tipHash, Digest: manifestDigest, Artifacts: arts}, nil
}

// shipBatch plans and ships one batch to every target, recording the digest on
// success through each target's ledger.
func (r *Runner) shipBatch(ctx context.Context, batch targets.Batch) error {
	for _, t := range r.targets {
		ledger, err := r.ledgerFor(t.Name())
		if err != nil {
			return fmt.Errorf("open ledger %s: %w", t.Name(), err)
		}
		objects, err := t.Plan(batch)
		if err != nil {
			return fmt.Errorf("plan %s: %w", t.Name(), err)
		}
		if err := t.Ship(ctx, batch, objects, ledger); err != nil {
			return fmt.Errorf("ship %s: %w", t.Name(), err)
		}
		r.log.Info("range shipped", zap.String("target", t.Name()), zap.Int64("to", batch.To))
	}
	return nil
}

// ledgerFor returns the cached ledger for one target, opening it on first use.
func (r *Runner) ledgerFor(name string) (*targets.FileLedger, error) {
	if l, ok := r.ledgers[name]; ok {
		return l, nil
	}
	l, err := targets.OpenLedger(filepath.Join(r.cfg.StateDir(), name, "shipped.jsonl"))
	if err != nil {
		return nil, err
	}
	if r.ledgers == nil {
		r.ledgers = make(map[string]*targets.FileLedger)
	}
	r.ledgers[name] = l
	return l, nil
}

// manifestDigest returns the sha256 hex digest of one range's manifest.json.
func manifestDigest(dir string) (string, error) {
	digest, _, err := digestFile(scan.RangeManifestPath(dir))
	if err != nil {
		return "", fmt.Errorf("digest manifest: %w", err)
	}
	return digest, nil
}

// rangeArtifactKind names the class of a file inside a range directory.
func rangeArtifactKind(name string) targets.ArtifactKind {
	if scan.IsRangeManifest(name) {
		return targets.KindRangeManifest
	}
	return targets.KindRangeFile
}

// digestFile returns the sha256 hex digest and size of one file.
func digestFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}
