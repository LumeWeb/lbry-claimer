// Package daemon runs the scan loop: follow the source tip, write one range
// at a time, verify each written range, and stop cleanly on signal.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/config"
	"go.lumeweb.com/lbry-claimer/internal/index"
	"go.lumeweb.com/lbry-claimer/internal/scan"
	"go.lumeweb.com/lbry-claimer/internal/source"
	"go.uber.org/zap"
)

// Runner owns the loop. It is safe to run once; it is not safe to run twice
// at the same time against the same output directory.
type Runner struct {
	cfg  *config.Config
	log  *zap.Logger
	src  source.BlockSource
	scan *scan.Scanner
	// events is every verified event seen so far, accumulated for the index.
	// The seeded range events and each new range's events are appended here.
	events []chain.Event
}

func New(cfg *config.Config, log *zap.Logger, src source.BlockSource) *Runner {
	return &Runner{cfg: cfg, log: log, src: src, scan: scan.New(src)}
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
	ranges, err := scan.VerifiedRanges(r.cfg.Scan.DataDir)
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
			_, err = scan.VerifyChainFloor(r.cfg.Scan.DataDir, r.cfg.Scan.Floor)
		} else {
			_, err = scan.VerifyChain(r.cfg.Scan.DataDir)
		}
		if err != nil {
			return fmt.Errorf("existing output is not a chain: %w", err)
		}
	}
	next, err := r.startHeight(ctx, ranges)
	if err != nil {
		return err
	}
	if err := r.seed(ranges, next); err != nil {
		return err
	}
	r.log.Info("daemon started",
		zap.String("source", r.cfg.Source.Type),
		zap.String("address", r.address()),
		zap.Int64("next_height", next),
		zap.String("data_dir", r.cfg.Scan.DataDir),
		zap.Duration("poll", time.Duration(r.cfg.Scan.Poll)*time.Second),
	)

	ticker := time.NewTicker(time.Duration(r.cfg.Scan.Poll) * time.Second)
	defer ticker.Stop()

	for {
		if err := r.step(ctx, &next); err != nil {
			if errors.Is(err, context.Canceled) {
				r.log.Info("daemon stopped", zap.Int64("next_height", next))
				return nil
			}
			// A failed range must not skip blocks. Log and retry the same
			// height on the next tick.
			r.log.Error("scan range failed", zap.Int64("height", next), zap.Error(err))
		}
		select {
		case <-ctx.Done():
			r.log.Info("daemon stopped", zap.Int64("next_height", next))
			return nil
		case <-ticker.C:
		}
	}
}

// seed replays the events of every verified range below next into the spend
// index, so a spend of a claim created earlier still resolves.
func (r *Runner) seed(ranges []scan.Range, next int64) error {
	if next <= 1 || len(ranges) == 0 {
		return nil
	}
	var events []chain.Event
	for _, rg := range ranges {
		if rg.To >= next {
			continue
		}
		ev, err := scan.ReadEvents(rg.Dir)
		if err != nil {
			return fmt.Errorf("seed %s: %w", rg.Dir, err)
		}
		events = append(events, ev...)
	}
	r.scan.Seed(events)
	r.events = append(r.events, events...)
	r.log.Info("seeded spend state", zap.Int("events", len(events)), zap.Int64("before_height", next))
	return r.writeIndex()
}

// writeIndex exports the query views from every verified event accumulated so
// far. The whole index is rewritten after each range; incremental updates are
// deferred until a measurement demands them.
func (r *Runner) writeIndex() error {
	dir := index.Dir(r.cfg.Scan.DataDir)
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
		return nil
	}
	from := *next
	to := from + r.cfg.Scan.Depth - 1
	if to > tip {
		to = tip
	}

	res, err := r.scan.Scan(ctx, from, to)
	if err != nil {
		return err
	}
	dir := scan.RangeDir(r.cfg.Scan.DataDir, from, to)
	m, err := scan.Write(dir, res)
	if err != nil {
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
			return fmt.Errorf("verify %s: %w", dir, err)
		}
		r.log.Info("range verified", zap.String("dir", dir), zap.String("event_root", m.EventRoot))
	}
	r.events = append(r.events, res.Events...)
	if err := r.writeIndex(); err != nil {
		// The range is already on disk. Drop the unindexed events so a retry
		// of the same height does not duplicate them in the next build.
		r.events = r.events[:len(r.events)-len(res.Events)]
		return err
	}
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
