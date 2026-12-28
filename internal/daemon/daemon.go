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

// errIndexCommit marks a failed incremental index fold in step. The index views
// may be ahead of their manifest after a partial fold, and only the start-up
// rebuild can vouch for the coverage again, so the run stops instead of retrying;
// the next start's seed path rebuilds the index before the loop resumes.
var errIndexCommit = errors.New("index commit failed")

// Runner owns the loop. It is safe to run once; it is not safe to run twice
// at the same time against the same output directory.
type Runner struct {
	cfg  *config.Config
	log  *zap.Logger
	src  source.BlockSource
	scan *scan.Scanner
	// written holds the ranges committed during this run. A failed attempt can
	// consume spend state for claims those ranges created, and they exist on
	// disk but not in the startup range list, so reseeding must include them.
	written     []scan.Range
	lastTipHash string
	// channelKeys maps each certificate claim's display id to the keys it has
	// published, in arrival order, gathered from every verified event so an item
	// signed by a certificate claimed in an earlier range still verifies.
	channelKeys map[string][]trie.ChannelKey
	// entityOwners maps each claim id seen created to the name it belongs to,
	// carried across ranges so a spend of a claim created in an earlier range
	// still attaches to that name's entity row. It grows with claims, not with
	// events: one small string pair per claim ever seen.
	entityOwners map[string]string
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
	if err := r.seed(ranges, next); err != nil {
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
	// The flat winners file derives from the shard files just reconciled, so it
	// runs after them.
	if err := r.reconcileWinnersFile(ranges); err != nil {
		return err
	}
	// The entities file derives from the entity shard files, so the shards are
	// reconciled before it.
	if err := r.reconcileEntityShards(ranges); err != nil {
		return err
	}
	if err := r.reconcileEntities(ranges); err != nil {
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

// initViewState allocates the small cross-range state every start builds through
// one path. The reader-facing shard views are derived per range and committed
// straight to disk; nothing coverage-sized is retained here.
func (r *Runner) initViewState() {
	r.channelKeys = make(map[string][]trie.ChannelKey)
	r.entityOwners = make(map[string]string)
}

// seed replays the events of every verified range below next into the spend
// index, so a spend of a claim created earlier still resolves. Each range is
// replayed from its own file and released; the value-free coverage is held only
// long enough to decide whether the on-disk index already describes it, and the
// reader-facing views are rebuilt by the reconcile paths that follow, streaming
// the same ranges through the merge entry points. Entity owners gather per range
// so a spend of a claim created earlier still attaches to its name's row.
func (r *Runner) seed(ranges []scan.Range, next int64) error {
	if next <= 1 || len(ranges) == 0 {
		return nil
	}
	total := 0
	var topHeight int64
	for _, rg := range ranges {
		if rg.To >= next {
			continue
		}
		ev, err := scan.ReadEvents(rg.Dir)
		if err != nil {
			return fmt.Errorf("seed %s: %w", rg.Dir, err)
		}
		// Values are refilled per range for the spend index and channel keys and
		// dropped with this slice, so no coverage-sized value copy lives in memory.
		// Channel keys gather as each range seeds: an item verifies against a
		// certificate published at or before its height, so ranges in log order see
		// every key their items can use.
		if err := scan.FillEventValues(rg.Dir, ev); err != nil {
			return fmt.Errorf("seed values %s: %w", rg.Dir, err)
		}
		r.scan.Seed(ev)
		trie.MergeChannelKeys(r.channelKeys, trie.ChannelKeysFrom(ev))
		// Owners gain this range's creates and carry across ranges; the returned
		// per-name updates are dropped -- the reconcile paths re-derive them by
		// streaming the same ranges when a fold is needed.
		trie.EntityUpdates(ev, r.entityOwners)
		for i := range ev {
			if ev[i].Height > topHeight {
				topHeight = ev[i].Height
			}
		}
		total += len(ev)
	}
	r.log.Info("seeded spend state", zap.Int("events", total), zap.Int64("before_height", next))
	// The index is derived from the verified event log, so a manifest that
	// already covers exactly the events seeded here needs no rewrite. Skipping
	// the start-up rewrite keeps restart cost proportional to new ranges -- and
	// with it, any coverage-sized retention: the skip path above holds each range's
	// events only until the loop moves on.
	if indexCurrent(index.Dir(r.cfg.Store.Dir), topHeight, total) {
		r.log.Info("index current; skip start-up rewrite",
			zap.Int64("to", topHeight), zap.Int("events", total))
		return nil
	}
	// Stale or absent: rebuild from the seeded coverage. Fold range by range
	// through the index's incremental entry point, so this path never holds the
	// whole event log.
	var seeded []scan.Range
	for _, rg := range ranges {
		if rg.To < next {
			seeded = append(seeded, rg)
		}
	}
	return r.rebuildIndexViews(seeded)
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

// rebuildIndexViews rewrites the query views over verified ranges one range at a
// time, so no path holds the whole event log. The cleared index directory makes the
// first fold cold-build and later folds merge through index.Update; output is
// byte-identical to index.Build over the same union. Index rows never serialize
// chain.Event.Value (json:"-"), so refilling values would change nothing.
func (r *Runner) rebuildIndexViews(ranges []scan.Range) error {
	dir := index.Dir(r.cfg.Store.Dir)
	if len(ranges) == 0 {
		// No coverage: the rewrite always wrote empty views and a zero-span
		// manifest; keep that byte-for-byte. An empty log holds nothing.
		m, err := index.Build(dir, nil)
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
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("clear index: %w", err)
	}
	var last *index.Manifest
	if err := r.streamCoverage(ranges, false, func(rg scan.Range, ev []chain.Event) error {
		m, uerr := index.Update(dir, ev)
		if uerr != nil {
			return fmt.Errorf("update index %s: %w", rg.Dir, uerr)
		}
		last = m
		return nil
	}); err != nil {
		return err
	}
	r.log.Info("index written",
		zap.Int("events", last.EventCount),
		zap.Int64("from", last.From),
		zap.Int64("to", last.To),
		zap.String("dir", dir),
	)
	return nil
}

// updateIndex folds this range's events into the query views on disk, bound to
// the new coverage. The fold streams each view file one row at a time and merges
// with the range's rows under the view's order, so no coverage-sized buffer is
// built; the manifest is written last, and a fold it cannot vouch for fails with
// index.ErrRebuildRequired.
func (r *Runner) updateIndex(events []chain.Event) error {
	dir := index.Dir(r.cfg.Store.Dir)
	m, err := index.Update(dir, events)
	if errors.Is(err, index.ErrRebuildRequired) {
		r.log.Warn("index state unusable; rebuilding from verified coverage", zap.String("reason", err.Error()))
		return r.rebuildIndex()
	}
	if err != nil {
		return fmt.Errorf("update index: %w", err)
	}
	r.log.Info("index updated",
		zap.Int("events", m.EventCount),
		zap.Int64("from", m.From),
		zap.Int64("to", m.To),
		zap.String("dir", dir),
	)
	return nil
}

// rebuildIndex rewrites the query views over every verified range on disk. It is
// the fallback for a fold that cannot vouch for the state behind it -- a view file
// missing or tampered, or a manifest that disagrees with them -- and it folds
// range by range through the index's incremental entry point, so no path holds the
// whole event log.
func (r *Runner) rebuildIndex() error {
	ranges, err := scan.VerifiedRanges(r.cfg.Store.Dir)
	if err != nil {
		return fmt.Errorf("verified ranges: %w", err)
	}
	return r.rebuildIndexViews(ranges)
}

// streamCoverage streams every verified range's events through fn one at a time,
// so a rebuild folds ranges through the merge entry points without holding more
// than one range plus whatever fn retains. Values are refilled per range only
// when fn derives rows that need them; nothing coverage-sized lives in memory.
func (r *Runner) streamCoverage(ranges []scan.Range, withValues bool, fn func(rg scan.Range, ev []chain.Event) error) error {
	for _, rg := range ranges {
		ev, err := scan.ReadEvents(rg.Dir)
		if err != nil {
			return fmt.Errorf("read %s: %w", rg.Dir, err)
		}
		if withValues {
			if err := scan.FillEventValues(rg.Dir, ev); err != nil {
				return fmt.Errorf("fill values %s: %w", rg.Dir, err)
			}
		}
		if err := fn(rg, ev); err != nil {
			return err
		}
	}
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
	r.written = append(r.written, scan.Range{From: m.From, To: m.To, Dir: dir})
	if err := r.updateIndex(res.Events); err != nil {
		// The range is already on disk. Drop it from the committed list so a retry
		// does not double-count it, and stop: the index views may be ahead of their
		// manifest after a partial fold, and only the start-up rebuild can vouch for
		// the coverage again.
		r.written = r.written[:len(r.written)-1]
		r.ext.Rollback()
		return fmt.Errorf("%w: %v", errIndexCommit, err)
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

	// The checkpoint is durable. Refresh the winner view for every name this range
	// touched — the trie now holds the range's changes — and fold those names into
	// the shard view: only their slots are read back verified, refolded, and
	// rewritten, while untouched slots keep their files. The flat winners file then
	// streams from those slot files one slot at a time, so neither output holds the
	// winner set in memory beyond the fold itself. A failure here is fatal like the
	// rest of the commit window: the checkpoint already advanced, so an in-process
	// retry would append the range's blocks again. Stale or missing winners state
	// is rebuilt from verified coverage at the next start.
	deltas, err := r.refreshWinners(pending)
	if err != nil {
		return fmt.Errorf("%w: refresh winners: %w", errTrieCommit, err)
	}
	if _, err := r.mergeWinnersShards(deltas, m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write winners shards: %w", errTrieCommit, err)
	}
	if _, err := r.writeWinnersFile(m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write winners: %w", errTrieCommit, err)
	}
	// The entity view and its reader-facing shard projection derive from the same
	// verified events and winner map this range just committed. This range's records
	// fold into the slots the touched names hash to — existing slot files are read
	// back verified, regrouped under the same stable sort, and rewritten — and the
	// flat entities file streams from those slot files one slot at a time. The owner
	// map gains this range's creates so spends of claims created in earlier ranges
	// still attach. A failure here is fatal like the rest of the commit window.
	updates := trie.EntityUpdates(res.Events, r.entityOwners)
	if _, _, err := r.mergeEntityViews(updates, m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write entity views: %w", errTrieCommit, err)
	}
	// The content view is a pointer index, not another copy of the records: each
	// content hash maps to the claim that declares it. This range's rows fold
	// straight into the slots they touch — existing slot files are read back
	// verified, refolded under the same invariant, and rewritten, while untouched
	// slots keep their files — so no coverage-sized set lives in memory; a failure
	// here is fatal like the rest of the commit window.
	if _, err := r.mergeContentShards(trie.ContentRowsFrom(res.Events), m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write content shards: %w", errTrieCommit, err)
	}
	// The token view is an alias index of the words and tags claims carry, so
	// readers can find a claim by what it says rather than by name or content hash.
	// This range's rows fold straight into the slots they touch under the same cap
	// and ordering the set applies; a failure here is fatal like the rest of the
	// commit window.
	if _, err := r.mergeTokenShards(trie.TokenRowsFrom(res.Events), m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write token shards: %w", errTrieCommit, err)
	}
	// The channel directory lists a channel's items by the channel claim ID its
	// signed values carry, so readers can walk a channel without scanning names.
	// Each row must verify against its certificate's key: gather this range's
	// certificates into the cumulative map first, then fold only the verified rows
	// into the slots they touch; a failure here is fatal like the rest of the commit
	// window. Only the signed era contributes: pre-envelope values name no channel.
	trie.MergeChannelKeys(r.channelKeys, trie.ChannelKeysFrom(res.Events))
	rows, st := trie.ChannelRowsFrom(res.Events, r.channelKeys)
	r.log.Info("channel verification",
		zap.Int("signed", st.Signed),
		zap.Int("verified", st.Verified),
		zap.Int("failed", st.Failed),
		zap.Int("unknown_key", st.UnknownKey),
		zap.Int("bad_outpoint", st.BadOutpoint))
	if _, err := r.mergeChannelShards(rows, m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write channel shards: %w", errTrieCommit, err)
	}
	// The name directory lists every claim under its name, so readers can browse and
	// autocomplete without scanning the event log. This range's rows fold into the
	// directory here — the layout is position-global, so the fold re-packs the
	// chunks from the first changed one and skips chunk files whose bytes are
	// unchanged; a failure here is fatal like the rest of the commit window.
	if _, err := r.mergeNameShards(trie.NameRowsFrom(res.Events), m.To, res.TipHash()); err != nil {
		return fmt.Errorf("%w: write name shards: %w", errTrieCommit, err)
	}
	// The uri view lets readers resolve a source url straight to the claim that
	// carries it. This range's rows fold straight into the slots they touch; a
	// failure is fatal like the rest of the commit window.
	if _, err := r.mergeURIShards(trie.URIRowsFrom(res.Events), m.To, res.TipHash()); err != nil {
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
				ext.AdoptUTXOs(cp.UTXOs)
				cp.UTXOs = nil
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
			ext.AdoptUTXOs(cp.UTXOs)
			cp.UTXOs = nil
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
		// A kill inside a rebuild loses every range scanned so far unless the
		// checkpoint advances with each one. Saving it per range lets the next
		// start heal the tail instead of beginning the rebuild over.
		ct.FlushToDisk()
		if err := trie.SaveCheckpointUTXOs(cpPath, rng.To, int64(ct.Height()), rng.Manifest.TipHash, ext.UnspentUTXOs()); err != nil {
			return fmt.Errorf("rebuild checkpoint %d-%d: %w", rng.From, rng.To, err)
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
	ext.AdoptUTXOs(cp.UTXOs)
	cp.UTXOs = nil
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
// is rebuilt by reading every verified event's name back through the trie. The
// flat winners file is exported by reconcileWinnersFile after the shard state is
// committed, since it streams from the shard files. A cold start has neither
// state nor coverage to reconcile against; its first range write produces the
// map.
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

	// Stream the coverage one range at a time and keep only the compact result:
	// the distinct-name set, from which the winners map is built below. No path
	// holds more than one range's events plus that set.
	names := make(map[string]struct{})
	if err := r.streamCoverage(ranges, false, func(rg scan.Range, ev []chain.Event) error {
		for i := range ev {
			if ev[i].Name != "" {
				names[ev[i].Name] = struct{}{}
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("winners rebuild: %w", err)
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
	// The flat file rides along with the rebuild: a manifest that vouched for a
	// file the trie no longer matches, or a file the disk corrupted, is rewritten
	// from the same map so an idle daemon still exports a consistent winners.jsonl.
	if _, werr := trie.WriteWinners(dir, r.winners, r.cp.Height, r.cp.TrieHeight, r.cp.Hash); werr != nil {
		return fmt.Errorf("rewrite winners: %w", werr)
	}
	r.log.Info("winners written", zap.Int("names", len(r.winners)), zap.Int64("height", r.cp.Height))
	return nil
}

// refreshWinners reads back the trie node for every name this range's changes
// touched and updates or drops its winner, returning one delta per touched name:
// a present winner to fold into the shard view, or an absent one that drops the
// name out. Names come from claim scripts, the same bytes the trie indexes by; a
// name with no active best claim leaves no winner and drops out of the map. A
// name the trie has never seen yields no node, which is not an error.
func (r *Runner) refreshWinners(pending [][]change.Change) (map[string]trie.WinnerDelta, error) {
	seen := make(map[string]struct{})
	for _, chgs := range pending {
		for _, chg := range chgs {
			if len(chg.Name) > 0 {
				seen[string(chg.Name)] = struct{}{}
			}
		}
	}
	height := r.ct.Height()
	deltas := make(map[string]trie.WinnerDelta, len(seen))
	for name := range seen {
		tn, err := r.ct.NodeAt(height, []byte(name))
		if err != nil {
			return nil, fmt.Errorf("node at %d for %q: %w", height, name, err)
		}
		d := trie.WinnerDelta{Name: name}
		if w, ok := trie.WinnerOf(name, tn); ok {
			r.winners[name] = w
			d.Winner, d.Present = w, true
		} else {
			delete(r.winners, name)
		}
		deltas[name] = d
	}
	return deltas, nil
}

// mergeWinnersShards folds this range's winner deltas into the sharded winner
// view: only the slots the touched names hash to are read back verified,
// refolded, and rewritten; untouched slots keep their files. Writer state that
// is legacy-shaped or corrupt fails with trie.ErrShardStateUnusable and falls
// back to one full rewrite from the winner map -- small per-name state, a
// rewrite cost, never a correctness cost.
func (r *Runner) mergeWinnersShards(deltas map[string]trie.WinnerDelta, height int64, tipHash string) (*trie.ShardManifest, error) {
	dir := trie.Dir(r.cfg.Store.Dir)
	m, err := trie.MergeWinnersShards(dir, deltas, height, int64(r.ct.Height()), tipHash)
	if errors.Is(err, trie.ErrShardStateUnusable) {
		r.log.Warn("winners shard state unusable; rewriting from the winner map")
		m, err = trie.WriteWinnersShards(dir, r.winners, height, int64(r.ct.Height()), tipHash)
		if err != nil {
			return nil, fmt.Errorf("write winners shards: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("merge winners shards: %w", err)
	}
	r.log.Info("winner shards written", zap.Int("names", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// writeWinnersFile derives winners.jsonl from the sharded winner view on disk,
// streaming its slot files one at a time so the whole file never lives in memory.
// Writer state that is legacy-shaped or corrupt fails with
// trie.ErrShardStateUnusable and falls back to one full rewrite from the winner
// map. Callers sit at a durability boundary: after a range's shards are merged,
// or after a reconcile found the file unbound.
func (r *Runner) writeWinnersFile(height int64, tipHash string) (*trie.WinnersManifest, error) {
	dir := trie.Dir(r.cfg.Store.Dir)
	m, err := trie.WriteWinnersFile(dir, height, int64(r.ct.Height()), tipHash)
	if errors.Is(err, trie.ErrShardStateUnusable) {
		r.log.Warn("winners shard state unusable; rewriting the file from the winner map")
		m, err = trie.WriteWinners(dir, r.winners, height, int64(r.ct.Height()), tipHash)
		if err != nil {
			return nil, fmt.Errorf("write winners: %w", err)
		}
	} else if err != nil {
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
	_, err := trie.WriteWinnersShards(trie.Dir(r.cfg.Store.Dir), r.winners, last.To, int64(r.ct.Height()), last.Manifest.TipHash)
	return err
}

// reconcileWinnersFile makes winners.jsonl match the trie state on disk before
// the loop starts. When it is bound to the current checkpoint it is left as-is;
// when it is missing, corrupt, or stale it streams from the shard files just
// committed, so an idle daemon still exports it. A cold start has neither state
// nor coverage to reconcile against; its first range write produces the file.
func (r *Runner) reconcileWinnersFile(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	raw, err := os.ReadFile(trie.WinnersManifestPath(dir))
	if err == nil {
		var m trie.WinnersManifest
		if json.Unmarshal(raw, &m) == nil && m.Format == trie.WinnersFormat &&
			m.Height == r.cp.Height && m.TrieHeight == r.cp.TrieHeight && m.TipHash == r.cp.Hash {
			return nil
		}
	}
	r.log.Warn("winners file state unusable; re-deriving from shard files")
	last := ranges[len(ranges)-1]
	_, err = r.writeWinnersFile(last.To, last.Manifest.TipHash)
	return err
}

// reconcileEntityShards makes the sharded entity view match the trie state on
// disk before the loop starts. When it is bound to the current checkpoint it is
// left as-is; when it is missing or stale every verified range streams through
// the merge entry point one at a time, folding its records into the slots the
// touched names hash to under the winner map reconcileWinners just loaded, then
// an empty fold rebinds the manifest to the checkpoint state. Writer state that
// is legacy-shaped or corrupt fails with trie.ErrShardStateUnusable and falls
// back to one full rewrite over verified coverage -- a rewrite cost, never a
// correctness cost. A cold start has neither state nor coverage to reconcile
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
	err := r.streamCoverage(ranges, false, func(rg scan.Range, ev []chain.Event) error {
		updates := trie.EntityUpdates(ev, r.entityOwners)
		_, merr := trie.MergeEntityShards(dir, updates, r.winners, rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if errors.Is(err, trie.ErrShardStateUnusable) {
		_, rerr := r.refoldEntityShards(ranges, last.To, last.Manifest.TipHash)
		return rerr
	}
	if err != nil {
		return err
	}
	// Rebind the manifest to the checkpoint state: the folds above bound it range
	// by range; the empty fold touches no slots and writes the final binding.
	if _, err := trie.MergeEntityShards(dir, nil, r.winners, last.To, int64(r.ct.Height()), last.Manifest.TipHash); err != nil {
		// The trailing rebind touches no slots; a state it cannot vouch for is
		// rebuilt over verified coverage rather than aborting startup.
		if !errors.Is(err, trie.ErrShardStateUnusable) {
			return err
		}
		_, rerr := r.refoldEntityShards(ranges, last.To, last.Manifest.TipHash)
		return rerr
	}
	return nil
}

// refoldEntityShards rebuilds the entity shard view from verified coverage in a
// staging directory and swaps it into place, so readers keep resolving against
// the bound view until the swap lands and no fold ever holds every event. The
// per-range folds bind the staged manifest as they go; a trailing empty fold
// touches no slots and rebinds it to the (height, tipHash) pair the caller asked
// for, and the swap moves that binding into the live position. The returned shard
// manifest describes the swapped-in view.
func (r *Runner) refoldEntityShards(ranges []scan.Range, height int64, tipHash string) (*trie.ShardManifest, error) {
	dir := trie.Dir(r.cfg.Store.Dir)
	staged := trie.StagingDir(dir, "entities")
	if err := os.RemoveAll(staged); err != nil {
		return nil, fmt.Errorf("clear entity staging: %w", err)
	}
	err := r.streamCoverage(ranges, false, func(rg scan.Range, ev []chain.Event) error {
		updates := trie.EntityUpdates(ev, r.entityOwners)
		_, merr := trie.MergeEntityShards(staged, updates, r.winners, rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if err != nil {
		return nil, err
	}
	sm, err := trie.MergeEntityShards(staged, nil, r.winners, height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, err
	}
	if serr := trie.SwapRefold("entities", staged, dir); serr != nil {
		return nil, serr
	}
	if err := os.RemoveAll(staged); err != nil {
		return nil, err
	}
	return sm, nil
}

// reconcileEntities makes the entities file match the trie state on disk before
// the loop starts. It runs after reconcileEntityShards, so the shard files it
// streams from are already bound: when the file is unbound it re-derives from
// them one slot at a time. Writer state that cannot vouch for those bytes falls
// back to one full rewrite over verified coverage. A cold start has neither
// state nor coverage to reconcile against; its first range write produces the
// file.
func (r *Runner) reconcileEntities(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	if trie.EntitiesBound(dir, r.cp.Height, r.cp.TrieHeight, r.cp.Hash) {
		return nil
	}
	r.log.Warn("entities state unusable; re-deriving from shard files")

	last := ranges[len(ranges)-1]
	_, err := r.writeEntitiesFile(last.To, last.Manifest.TipHash)
	return err
}

// writeEntitiesFile derives entities.jsonl from the sharded entity view on disk,
// streaming its slot files one at a time so the whole file never lives in memory.
// Writer state that is legacy-shaped or corrupt fails with
// trie.ErrShardStateUnusable and falls back to one full rewrite over verified
// coverage. Callers sit at a durability boundary: after a range's entity views
// are merged, or after a reconcile found the file unbound.
func (r *Runner) writeEntitiesFile(height int64, tipHash string) (*trie.EntitiesManifest, error) {
	dir := trie.Dir(r.cfg.Store.Dir)
	m, err := trie.WriteEntitiesFile(dir, height, int64(r.ct.Height()), tipHash)
	if errors.Is(err, trie.ErrShardStateUnusable) {
		return r.rewriteEntities(height, tipHash)
	}
	if err != nil {
		return nil, fmt.Errorf("write entities: %w", err)
	}
	r.log.Info("entities written", zap.Int("names", m.NameCount), zap.Int("claims", m.ClaimCount), zap.Int64("height", m.Height))
	return m, nil
}

// rewriteEntities rebuilds entities.jsonl over verified coverage one range at a
// time, refolding the entity shard view through staging so the rewrite also repairs
// the writer state whose absence triggered it. Output matches a whole-coverage
// WriteEntities.
func (r *Runner) rewriteEntities(height int64, tipHash string) (*trie.EntitiesManifest, error) {
	r.log.Warn("entity shard state unusable; rewriting entities from verified coverage")
	ranges, err := scan.VerifiedRanges(r.cfg.Store.Dir)
	if err != nil {
		return nil, fmt.Errorf("verified ranges: %w", err)
	}
	if _, err := r.refoldEntityShards(ranges, height, tipHash); err != nil {
		return nil, err
	}
	m, err := trie.WriteEntitiesFile(trie.Dir(r.cfg.Store.Dir), height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("write entities: %w", err)
	}
	r.log.Info("entities written", zap.Int("names", m.NameCount), zap.Int("claims", m.ClaimCount), zap.Int64("height", m.Height))
	return m, nil
}

// mergeEntityViews folds this range's record updates into the sharded entity
// view and derives the flat entities file from it, bound to the same checkpoint
// state. Writer state that cannot vouch for the slots on disk falls back to one
// full rewrite over verified coverage. Callers sit at a durability boundary:
// after a range's events and winner refresh are durable.
func (r *Runner) mergeEntityViews(updates map[string]map[string][]chain.Event, height int64, tipHash string) (*trie.EntitiesManifest, *trie.ShardManifest, error) {
	dir := trie.Dir(r.cfg.Store.Dir)
	sm, err := trie.MergeEntityShards(dir, updates, r.winners, height, int64(r.ct.Height()), tipHash)
	if errors.Is(err, trie.ErrShardStateUnusable) {
		return r.rewriteEntityViews(height, tipHash)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("merge entity shards: %w", err)
	}
	em, err := trie.WriteEntitiesFile(dir, height, int64(r.ct.Height()), tipHash)
	if errors.Is(err, trie.ErrShardStateUnusable) {
		return r.rewriteEntityViews(height, tipHash)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("write entities: %w", err)
	}
	r.log.Info("entity views written", zap.Int("names", em.NameCount), zap.Int("claims", em.ClaimCount), zap.Int("slots", sm.Slots), zap.Int64("height", em.Height))
	return em, sm, nil
}

// rewriteEntityViews rebuilds the entity view and its shard projection over
// verified coverage. The shard view refolds through the staging directory range
// by range and swaps into place, bound to the same checkpoint state; the flat file
// then derives from those slots one slot at a time. No path holds the whole event
// log, and both outputs match what a whole-coverage WriteEntityViews produces
// (pinned by TestStreamedRebuildsMatchCoverageRewrites).
func (r *Runner) rewriteEntityViews(height int64, tipHash string) (*trie.EntitiesManifest, *trie.ShardManifest, error) {
	r.log.Warn("entity view state unusable; rewriting from verified coverage")
	ranges, err := scan.VerifiedRanges(r.cfg.Store.Dir)
	if err != nil {
		return nil, nil, fmt.Errorf("verified ranges: %w", err)
	}
	sm, err := r.refoldEntityShards(ranges, height, tipHash)
	if err != nil {
		return nil, nil, err
	}
	em, err := trie.WriteEntitiesFile(trie.Dir(r.cfg.Store.Dir), height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, nil, fmt.Errorf("write entity views: %w", err)
	}
	r.log.Info("entity views written", zap.Int("names", em.NameCount), zap.Int("claims", em.ClaimCount), zap.Int("slots", sm.Slots), zap.Int64("height", em.Height))
	return em, sm, nil
}

// reconcileContentShards makes the sharded content view match the checkpoint on
// disk before the loop starts. When it is bound it is left as-is; when it is
// missing or stale every verified range streams through the merge entry point one
// at a time -- existing slot files are read back verified, refolded under the
// invariant the set applies, and rewritten -- then an empty fold rebinds the
// manifest. Writer state that cannot vouch for the slots on disk falls back to
// one full rewrite over verified coverage. A cold start has neither state nor
// coverage to reconcile against; its first range write produces the shards.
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
	err := r.streamCoverage(ranges, true, func(rg scan.Range, ev []chain.Event) error {
		_, merr := trie.MergeContentShards(dir, trie.ContentRowsFrom(ev), rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if errors.Is(err, trie.ErrShardStateUnusable) {
		_, werr := r.rewriteContentShards(last.To, last.Manifest.TipHash, ranges)
		return werr
	}
	if err != nil {
		return err
	}
	if _, err := trie.MergeContentShards(dir, nil, last.To, int64(r.ct.Height()), last.Manifest.TipHash); err != nil {
		// The trailing rebind touches no slots; a state it cannot vouch for is
		// rebuilt over verified coverage rather than aborting startup.
		if !errors.Is(err, trie.ErrShardStateUnusable) {
			return err
		}
		_, werr := r.rewriteContentShards(last.To, last.Manifest.TipHash, ranges)
		return werr
	}
	return nil
}

// mergeContentShards folds this range's content pointer rows into the slots they
// touch; writer state that cannot vouch for the slots on disk falls back to one
// full rewrite over verified coverage.
func (r *Runner) mergeContentShards(rows []trie.ContentPointer, height int64, tipHash string) (*trie.ShardManifest, error) {
	dir := trie.Dir(r.cfg.Store.Dir)
	m, err := trie.MergeContentShards(dir, rows, height, int64(r.ct.Height()), tipHash)
	if errors.Is(err, trie.ErrShardStateUnusable) {
		ranges, rerr := scan.VerifiedRanges(r.cfg.Store.Dir)
		if rerr != nil {
			return nil, fmt.Errorf("verified ranges: %w", rerr)
		}
		return r.rewriteContentShards(height, tipHash, ranges)
	}
	if err != nil {
		return nil, fmt.Errorf("merge content shards: %w", err)
	}
	r.log.Info("content shards written", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// rewriteContentShards rebuilds the sharded content view over verified coverage:
// every range streams one at a time through the merge entry point into a staging
// directory, an empty fold rebinds the manifest, and the swap moves it into place.
// No path holds the whole event log.
func (r *Runner) rewriteContentShards(height int64, tipHash string, ranges []scan.Range) (*trie.ShardManifest, error) {
	r.log.Warn("content shard state unusable; refolding from verified coverage into staging")
	dir := trie.Dir(r.cfg.Store.Dir)
	staged := trie.StagingDir(dir, "content")
	if err := os.RemoveAll(staged); err != nil {
		return nil, fmt.Errorf("clear content staging: %w", err)
	}
	err := r.streamCoverage(ranges, true, func(rg scan.Range, ev []chain.Event) error {
		_, merr := trie.MergeContentShards(staged, trie.ContentRowsFrom(ev), rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if err != nil {
		return nil, err
	}
	m, err := trie.MergeContentShards(staged, nil, height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("bind content shards: %w", err)
	}
	if serr := trie.SwapRefold("content", staged, dir); serr != nil {
		return nil, serr
	}
	if err := os.RemoveAll(staged); err != nil {
		return nil, fmt.Errorf("clear content staging: %w", err)
	}
	r.log.Info("content shards refolded", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// reconcileTokenShards makes the sharded token view match the checkpoint on disk
// before the loop starts. When it is bound it is left as-is; when it is missing
// or stale every verified range streams through the merge entry point one at a
// time -- existing slot files are read back verified, refolded under the cap and
// ordering the set applies, and rewritten -- then an empty fold rebinds the
// manifest. Writer state that cannot vouch for the slots on disk falls back to
// one full rewrite over verified coverage. A cold start has neither state nor
// coverage to reconcile against; its first range write produces the shards.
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
	err := r.streamCoverage(ranges, true, func(rg scan.Range, ev []chain.Event) error {
		_, merr := trie.MergeTokenShards(dir, trie.TokenRowsFrom(ev), rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if errors.Is(err, trie.ErrShardStateUnusable) {
		_, werr := r.rewriteTokenShards(last.To, last.Manifest.TipHash, ranges)
		return werr
	}
	if err != nil {
		return err
	}
	if _, err := trie.MergeTokenShards(dir, nil, last.To, int64(r.ct.Height()), last.Manifest.TipHash); err != nil {
		// The trailing rebind touches no slots; a state it cannot vouch for is
		// rebuilt over verified coverage rather than aborting startup.
		if !errors.Is(err, trie.ErrShardStateUnusable) {
			return err
		}
		_, werr := r.rewriteTokenShards(last.To, last.Manifest.TipHash, ranges)
		return werr
	}
	return nil
}

// mergeTokenShards folds this range's token pointer rows into the slots they
// touch; writer state that cannot vouch for the slots on disk falls back to one
// full rewrite over verified coverage.
func (r *Runner) mergeTokenShards(rows []trie.TokenPointer, height int64, tipHash string) (*trie.ShardManifest, error) {
	dir := trie.Dir(r.cfg.Store.Dir)
	m, err := trie.MergeTokenShards(dir, rows, height, int64(r.ct.Height()), tipHash)
	if errors.Is(err, trie.ErrShardStateUnusable) {
		ranges, rerr := scan.VerifiedRanges(r.cfg.Store.Dir)
		if rerr != nil {
			return nil, fmt.Errorf("verified ranges: %w", rerr)
		}
		return r.rewriteTokenShards(height, tipHash, ranges)
	}
	if err != nil {
		return nil, fmt.Errorf("merge token shards: %w", err)
	}
	r.log.Info("token shards written", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// rewriteTokenShards rebuilds the sharded token view over verified coverage:
// every range streams one at a time through the merge entry point into a staging
// directory, an empty fold rebinds the manifest, and the swap moves it into place.
// No path holds the whole event log.
func (r *Runner) rewriteTokenShards(height int64, tipHash string, ranges []scan.Range) (*trie.ShardManifest, error) {
	r.log.Warn("token shard state unusable; refolding from verified coverage into staging")
	dir := trie.Dir(r.cfg.Store.Dir)
	staged := trie.StagingDir(dir, "token")
	if err := os.RemoveAll(staged); err != nil {
		return nil, fmt.Errorf("clear token staging: %w", err)
	}
	err := r.streamCoverage(ranges, true, func(rg scan.Range, ev []chain.Event) error {
		_, merr := trie.MergeTokenShards(staged, trie.TokenRowsFrom(ev), rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if err != nil {
		return nil, err
	}
	m, err := trie.MergeTokenShards(staged, nil, height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("bind token shards: %w", err)
	}
	if serr := trie.SwapRefold("token", staged, dir); serr != nil {
		return nil, serr
	}
	if err := os.RemoveAll(staged); err != nil {
		return nil, fmt.Errorf("clear token staging: %w", err)
	}
	r.log.Info("token shards refolded", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// reconcileChannelShards makes the sharded channel view match the checkpoint on
// disk before the loop starts. When it is bound it is left as-is; when it is
// missing or stale every verified range streams through the merge entry point one
// at a time -- existing slot files are read back verified, refolded under the
// invariant the set applies, and rewritten -- then an empty fold rebinds the
// manifest. Writer state that cannot vouch for the slots on disk falls back to
// one full rewrite over verified coverage. A cold start has neither state nor
// coverage to reconcile against; its first range write produces the shards.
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
	err := r.streamCoverage(ranges, true, func(rg scan.Range, ev []chain.Event) error {
		rows, _ := trie.ChannelRowsFrom(ev, r.channelKeys)
		_, merr := trie.MergeChannelShards(dir, rows, rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if errors.Is(err, trie.ErrShardStateUnusable) {
		_, werr := r.rewriteChannelShards(last.To, last.Manifest.TipHash, ranges)
		return werr
	}
	if err != nil {
		return err
	}
	if _, err := trie.MergeChannelShards(dir, nil, last.To, int64(r.ct.Height()), last.Manifest.TipHash); err != nil {
		// The trailing rebind touches no slots; a state it cannot vouch for is
		// rebuilt over verified coverage rather than aborting startup.
		if !errors.Is(err, trie.ErrShardStateUnusable) {
			return err
		}
		_, werr := r.rewriteChannelShards(last.To, last.Manifest.TipHash, ranges)
		return werr
	}
	return nil
}

// mergeChannelShards folds this range's verified channel rows into the slots they
// touch; writer state that cannot vouch for the slots on disk falls back to one
// full rewrite over verified coverage.
func (r *Runner) mergeChannelShards(rows []trie.ChannelPointer, height int64, tipHash string) (*trie.ShardManifest, error) {
	dir := trie.Dir(r.cfg.Store.Dir)
	m, err := trie.MergeChannelShards(dir, rows, height, int64(r.ct.Height()), tipHash)
	if errors.Is(err, trie.ErrShardStateUnusable) {
		ranges, rerr := scan.VerifiedRanges(r.cfg.Store.Dir)
		if rerr != nil {
			return nil, fmt.Errorf("verified ranges: %w", rerr)
		}
		return r.rewriteChannelShards(height, tipHash, ranges)
	}
	if err != nil {
		return nil, fmt.Errorf("merge channel shards: %w", err)
	}
	r.log.Info("channel shards written", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// rewriteChannelShards rebuilds the sharded channel view over verified coverage:
// every range streams one at a time through the merge entry point into a staging
// directory, an empty fold rebinds the manifest, and the swap moves it into place.
// No path holds the whole event log.
func (r *Runner) rewriteChannelShards(height int64, tipHash string, ranges []scan.Range) (*trie.ShardManifest, error) {
	r.log.Warn("channel shard state unusable; refolding from verified coverage into staging")
	dir := trie.Dir(r.cfg.Store.Dir)
	staged := trie.StagingDir(dir, "channel")
	if err := os.RemoveAll(staged); err != nil {
		return nil, fmt.Errorf("clear channel staging: %w", err)
	}
	err := r.streamCoverage(ranges, true, func(rg scan.Range, ev []chain.Event) error {
		rows, _ := trie.ChannelRowsFrom(ev, r.channelKeys)
		_, merr := trie.MergeChannelShards(staged, rows, rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if err != nil {
		return nil, err
	}
	m, err := trie.MergeChannelShards(staged, nil, height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("bind channel shards: %w", err)
	}
	if serr := trie.SwapRefold("channel", staged, dir); serr != nil {
		return nil, serr
	}
	if err := os.RemoveAll(staged); err != nil {
		return nil, fmt.Errorf("clear channel staging: %w", err)
	}
	r.log.Info("channel shards refolded", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// reconcileNameShards commits the name directory when the on-disk state is
// missing or stale. When it is bound it is left as-is; when it is unbound every
// verified range streams through the merge entry point one at a time -- the
// position-global layout re-packs chunks from the first changed one, keeping
// chunk files whose bytes are unchanged -- then an empty fold rebinds the
// manifest. Writer state that cannot vouch for the chunks on disk falls back to
// one full rewrite over verified coverage. A cold start has neither state nor
// coverage to reconcile against; its first range write produces the directory.
func (r *Runner) reconcileNameShards(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	if trie.NameShardsBound(dir, r.cp.Height, r.cp.TrieHeight, r.cp.Hash) {
		return nil
	}
	r.log.Warn("name shards state unusable; rebuilding from verified coverage")

	last := ranges[len(ranges)-1]
	err := r.streamCoverage(ranges, false, func(rg scan.Range, ev []chain.Event) error {
		_, merr := trie.MergeNameShards(dir, trie.NameRowsFrom(ev), rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if errors.Is(err, trie.ErrShardStateUnusable) {
		_, werr := r.rewriteNameShards(last.To, last.Manifest.TipHash, ranges)
		return werr
	}
	if err != nil {
		return err
	}
	if _, err := trie.MergeNameShards(dir, nil, last.To, int64(r.ct.Height()), last.Manifest.TipHash); err != nil {
		// The trailing fold rebinds with no rows; a state it cannot vouch for is
		// rebuilt over verified coverage rather than aborting startup.
		if !errors.Is(err, trie.ErrShardStateUnusable) {
			return err
		}
		_, werr := r.rewriteNameShards(last.To, last.Manifest.TipHash, ranges)
		return werr
	}
	return nil
}

// mergeNameShards folds this range's directory rows into the position-global
// layout, re-packing chunks from the first changed one and skipping chunk files
// whose bytes are unchanged; writer state that cannot vouch for the chunks on
// disk falls back to one full rewrite over verified coverage.
func (r *Runner) mergeNameShards(rows []trie.NamePointer, height int64, tipHash string) (*trie.NameShardsManifest, error) {
	dir := trie.Dir(r.cfg.Store.Dir)
	m, err := trie.MergeNameShards(dir, rows, height, int64(r.ct.Height()), tipHash)
	if errors.Is(err, trie.ErrShardStateUnusable) {
		ranges, rerr := scan.VerifiedRanges(r.cfg.Store.Dir)
		if rerr != nil {
			return nil, fmt.Errorf("verified ranges: %w", rerr)
		}
		return r.rewriteNameShards(height, tipHash, ranges)
	}
	if err != nil {
		return nil, fmt.Errorf("merge name shards: %w", err)
	}
	r.log.Info("name shards written", zap.Int("rows", m.Count), zap.Int("chunks", m.Chunks), zap.Int64("height", m.Height))
	return m, nil
}

// rewriteNameShards rebuilds the name directory over verified coverage: every
// range streams one at a time through the merge entry point into a staging
// directory, an empty fold rebinds the manifest, and the swap moves it into place.
// No path holds the whole event log.
func (r *Runner) rewriteNameShards(height int64, tipHash string, ranges []scan.Range) (*trie.NameShardsManifest, error) {
	r.log.Warn("name shard state unusable; refolding from verified coverage into staging")
	dir := trie.Dir(r.cfg.Store.Dir)
	staged := trie.StagingDir(dir, "name")
	if err := os.RemoveAll(staged); err != nil {
		return nil, fmt.Errorf("clear name staging: %w", err)
	}
	err := r.streamCoverage(ranges, false, func(rg scan.Range, ev []chain.Event) error {
		_, merr := trie.MergeNameShards(staged, trie.NameRowsFrom(ev), rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if err != nil {
		return nil, err
	}
	m, err := trie.MergeNameShards(staged, nil, height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("bind name shards: %w", err)
	}
	if serr := trie.SwapRefold("name", staged, dir); serr != nil {
		return nil, serr
	}
	if err := os.RemoveAll(staged); err != nil {
		return nil, fmt.Errorf("clear name staging: %w", err)
	}
	r.log.Info("name shards refolded", zap.Int("chunks", m.Chunks), zap.Int64("height", m.Height))
	return m, nil
}

// reconcileURIShards makes the sharded uri view match the checkpoint on disk
// before the loop starts. When it is bound it is left as-is; when it is missing
// or stale every verified range streams through the merge entry point one at a
// time -- existing slot files are read back verified, refolded under the invariant
// the set applies, and rewritten -- then an empty fold rebinds the manifest.
// Writer state that cannot vouch for the slots on disk falls back to one full
// rewrite over verified coverage. A cold start has neither state nor coverage to
// reconcile against; its first range write produces the shards.
func (r *Runner) reconcileURIShards(ranges []scan.Range) error {
	if len(ranges) == 0 || r.cp == nil {
		return nil
	}
	dir := trie.Dir(r.cfg.Store.Dir)
	if trie.UriShardsBound(dir, r.cp.Height, r.cp.TrieHeight, r.cp.Hash) {
		return nil
	}
	r.log.Warn("uri shards state unusable; rebuilding from verified coverage")

	last := ranges[len(ranges)-1]
	// URI rows derive from the raw claim values, so the stream must refill them;
	// without values every range contributes zero rows and the rebind binds an
	// empty view over real coverage.
	err := r.streamCoverage(ranges, true, func(rg scan.Range, ev []chain.Event) error {
		_, merr := trie.MergeURIShards(dir, trie.URIRowsFrom(ev), rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if errors.Is(err, trie.ErrShardStateUnusable) {
		_, werr := r.rewriteURIShards(last.To, last.Manifest.TipHash, ranges)
		return werr
	}
	if err != nil {
		return err
	}
	if _, err := trie.MergeURIShards(dir, nil, last.To, int64(r.ct.Height()), last.Manifest.TipHash); err != nil {
		// The trailing rebind touches no slots; a state it cannot vouch for is
		// rebuilt over verified coverage rather than aborting startup.
		if !errors.Is(err, trie.ErrShardStateUnusable) {
			return err
		}
		_, werr := r.rewriteURIShards(last.To, last.Manifest.TipHash, ranges)
		return werr
	}
	return nil
}

// mergeURIShards folds this range's uri pointer rows into the slots they touch;
// writer state that cannot vouch for the slots on disk falls back to one full
// rewrite over verified coverage.
func (r *Runner) mergeURIShards(rows []trie.UriPointer, height int64, tipHash string) (*trie.ShardManifest, error) {
	dir := trie.Dir(r.cfg.Store.Dir)
	m, err := trie.MergeURIShards(dir, rows, height, int64(r.ct.Height()), tipHash)
	if errors.Is(err, trie.ErrShardStateUnusable) {
		ranges, rerr := scan.VerifiedRanges(r.cfg.Store.Dir)
		if rerr != nil {
			return nil, fmt.Errorf("verified ranges: %w", rerr)
		}
		return r.rewriteURIShards(height, tipHash, ranges)
	}
	if err != nil {
		return nil, fmt.Errorf("merge uri shards: %w", err)
	}
	r.log.Info("uri shards written", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
	return m, nil
}

// rewriteURIShards rebuilds the sharded uri view over verified coverage: every
// range streams one at a time through the merge entry point into a staging
// directory, an empty fold rebinds the manifest, and the swap moves it into place.
// No path holds the whole event log.
func (r *Runner) rewriteURIShards(height int64, tipHash string, ranges []scan.Range) (*trie.ShardManifest, error) {
	r.log.Warn("uri shard state unusable; refolding from verified coverage into staging")
	dir := trie.Dir(r.cfg.Store.Dir)
	staged := trie.StagingDir(dir, "uri")
	if err := os.RemoveAll(staged); err != nil {
		return nil, fmt.Errorf("clear uri staging: %w", err)
	}
	err := r.streamCoverage(ranges, true, func(rg scan.Range, ev []chain.Event) error {
		_, merr := trie.MergeURIShards(staged, trie.URIRowsFrom(ev), rg.To, int64(r.ct.Height()), rg.Manifest.TipHash)
		return merr
	})
	if err != nil {
		return nil, err
	}
	m, err := trie.MergeURIShards(staged, nil, height, int64(r.ct.Height()), tipHash)
	if err != nil {
		return nil, fmt.Errorf("bind uri shards: %w", err)
	}
	if serr := trie.SwapRefold("uri", staged, dir); serr != nil {
		return nil, serr
	}
	if err := os.RemoveAll(staged); err != nil {
		return nil, fmt.Errorf("clear uri staging: %w", err)
	}
	r.log.Info("uri shards refolded", zap.Int("rows", m.Count), zap.Int("slots", m.Slots), zap.Int64("height", m.Height))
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
