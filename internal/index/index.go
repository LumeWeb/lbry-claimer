// Package index builds query views over the event log so the archive can be
// looked up by name, claim ID, or transaction output. The views are derived
// from the verified event log; the log stays the source of truth.
package index

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

// Format is the index artifact version. It is written into every manifest and
// pinned by a test, like the range format.
const Format = "lbry-index/views/1"

const (
	nameFile     = "name.jsonl"
	claimIDFile  = "claim_id.jsonl"
	txFile       = "tx.jsonl"
	manifestName = "manifest.json"
)

// DirName is the directory, relative to the scan output directory, that holds
// the exported views. Its name does not parse as a range, so the range walk
// skips it.
const DirName = "index"

// Dir is where the index lives for a scan output directory.
func Dir(out string) string { return filepath.Join(out, DirName) }

// ManifestPath is where the index manifest lives inside an index directory.
func ManifestPath(dir string) string { return filepath.Join(dir, manifestName) }

// Domain separators keep each view root independent, mirroring the range
// manifest's header and event domains.
const (
	nameDomain    = "lbry-index/view/name/1\n"
	claimIDDomain = "lbry-index/view/claim_id/1\n"
	txDomain      = "lbry-index/view/tx/1\n"
)

// View is one built-in view as recorded in the manifest.
type View struct {
	ID    string `json:"id"`
	File  string `json:"file"`
	Count int    `json:"count"`
	Root  string `json:"root"`
}

// Manifest describes the exported index. It is written after the view files so
// it commits to their roots.
type Manifest struct {
	Format     string `json:"format"`
	From       int64  `json:"from"`
	To         int64  `json:"to"`
	EventCount int    `json:"event_count"`
	Views      []View `json:"views"`
}

// ErrRebuildRequired marks an index state the incremental Update path cannot
// vouch for: a missing, malformed, or format-mismatched manifest, a missing view
// file, rows that fail to decode, or a view whose line count disagrees with its
// recorded count. Callers rebuild from verified coverage instead; the fallback
// costs one rewrite and never correctness.
var ErrRebuildRequired = errors.New("index rebuild required")

// viewSpec describes one index view: its identity on disk, placement domain,
// which events it keeps, and its total order.
type viewSpec struct {
	id     string
	file   string
	domain string
	keep   func(chain.Event) bool
	less   func(a, b chain.Event) bool
}

var viewSpecs = []viewSpec{
	{id: "name", file: nameFile, domain: nameDomain, keep: func(ev chain.Event) bool { return ev.Name != "" }, less: lessByName},
	{id: "claim_id", file: claimIDFile, domain: claimIDDomain, keep: func(ev chain.Event) bool { return ev.ClaimID != "" }, less: lessByClaimID},
	{id: "tx", file: txFile, domain: txDomain, keep: func(chain.Event) bool { return true }, less: lessByTx},
}

// Update folds events into the index views already in dir, bound to the new
// coverage: each view file streams in one row at a time -- its line count
// verified against the manifest's record -- merges with the range's rows under
// the view's order (ties keeping the older arrival first, exactly as Build's
// stable sort does over the whole log), and writes back through a temp file.
// The manifest is written last, so a bound manifest always has its views behind
// it. With no readable manifest the call falls back to Build over these events,
// which is what a cold start needs. Any state Update cannot vouch for fails with
// ErrRebuildRequired before the manifest is rebound.
func Update(dir string, events []chain.Event) (*Manifest, error) {
	md, err := os.ReadFile(ManifestPath(dir))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("index: read manifest: %w", err)
		}
		// No manifest yet: a cold build over these events is the same bytes Build
		// would write for them.
		return Build(dir, events)
	}
	var prev Manifest
	if err := json.Unmarshal(md, &prev); err != nil || prev.Format != Format {
		return nil, fmt.Errorf("%w: index manifest missing or malformed", ErrRebuildRequired)
	}
	viewsByID := make(map[string]View, len(prev.Views))
	for _, v := range prev.Views {
		viewsByID[v.ID] = v
	}
	for _, spec := range viewSpecs {
		if _, ok := viewsByID[spec.id]; !ok {
			return nil, fmt.Errorf("%w: index manifest records no %s view", ErrRebuildRequired, spec.id)
		}
	}

	// Coverage grows: a fold extends the recorded span rather than replacing it,
	// so the manifest keeps describing every event the views hold. A manifest with
	// no events yet has no span to extend; this fold sets it.
	from, to := prev.From, prev.To
	if len(events) > 0 {
		if prev.EventCount == 0 {
			// A manifest with no events has no span to extend; seed it with the
			// first event so the loop below only widens it, never overwrites the
			// minimum with whatever height comes last.
			from, to = events[0].Height, events[0].Height
		}
		for _, ev := range events {
			if ev.Height < from {
				from = ev.Height
			}
			if ev.Height > to {
				to = ev.Height
			}
		}
	}

	nextViews := make([]View, 0, len(viewSpecs))
	for _, spec := range viewSpecs {
		view, err := updateView(dir, spec, viewsByID[spec.id], events)
		if err != nil {
			return nil, err
		}
		nextViews = append(nextViews, view)
	}

	manifest := Manifest{Format: Format, From: from, To: to, EventCount: prev.EventCount + len(events), Views: nextViews}
	data, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("index: marshal manifest: %w", err)
	}
	if err := writeAtomic(ManifestPath(dir), data); err != nil {
		return nil, err
	}
	return &manifest, nil
}

// updateView merges events into one view file already in dir and writes it back,
// returning the new View record. The old file streams in one event at a time; its
// line count must equal the manifest's recorded count or the call fails with
// ErrRebuildRequired -- a truncated or tampered view is never trusted. The merge
// keeps every row, including rows tied under the view's order: Build's stable
// sort writes both tied rows in arrival order, and the old file arrived before
// this batch, so the bytes equal what Build writes over the whole log. The new file is written through a temp file
// with its domain root hashed as it streams, then renamed, so a crash leaves the
// old views behind a stale manifest rather than a half-written set.
func updateView(dir string, spec viewSpec, old View, events []chain.Event) (View, error) {
	batch := make([]chain.Event, 0, len(events))
	for _, ev := range events {
		if spec.keep(ev) {
			batch = append(batch, ev)
		}
	}
	sort.SliceStable(batch, func(a, b int) bool { return spec.less(batch[a], batch[b]) })

	path := filepath.Join(dir, spec.file)
	f, err := os.Open(path)
	if err != nil {
		return View{}, fmt.Errorf("%w: index view %s missing or unreadable: %v", ErrRebuildRequired, spec.file, err)
	}
	tmpPath := path + ".tmp"
	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		_ = f.Close()
		return View{}, fmt.Errorf("index: write %s: %w", tmpPath, err)
	}
	ok := false
	defer func() {
		_ = f.Close()
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	h.Write([]byte(spec.domain))
	w := bufio.NewWriter(tmp)
	dec := json.NewDecoder(bufio.NewReader(f))
	takeOld := func() (chain.Event, error) {
		var ev chain.Event
		if err := dec.Decode(&ev); err != nil {
			if errors.Is(err, io.EOF) {
				return ev, fmt.Errorf("%w: index view %s holds fewer rows than its manifest records", ErrRebuildRequired, spec.file)
			}
			return ev, fmt.Errorf("%w: index view %s row decode failed: %v", ErrRebuildRequired, spec.file, err)
		}
		return ev, nil
	}

	count, i, j := 0, 0, 0

	writeEv := func(ev chain.Event) error {
		line, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("index: marshal event: %w", err)
		}
		line = append(line, '\n')
		if _, err := w.Write(line); err != nil {
			return fmt.Errorf("index: write %s: %w", tmpPath, err)
		}
		h.Write(line)
		count++
		return nil
	}

	// held is an old row read but not yet emitted: it sorts after the batch row
	// at the head, so the batch row goes first and held waits for the next
	// comparison. Emitting held right behind that batch row would break global
	// order whenever later batch rows sort before held.
	var held chain.Event
	haveHeld := false

	for i < old.Count || j < len(batch) {
		switch {
		case haveHeld && (j >= len(batch) || !spec.less(batch[j], held)):
			// held sorts first -- ties keep the older arrival -- or the batch is done.
			if err := writeEv(held); err != nil {
				return View{}, err
			}
			haveHeld = false
		case j >= len(batch):
			o, err := takeOld()
			if err != nil {
				return View{}, err
			}
			i++
			if err := writeEv(o); err != nil {
				return View{}, err
			}
		case i >= old.Count:
			if err := writeEv(batch[j]); err != nil {
				return View{}, err
			}
			j++
		default:
			if !haveHeld {
				o, err := takeOld()
				if err != nil {
					return View{}, err
				}
				i++
				held = o
				haveHeld = true
			}
			b := batch[j]
			switch {
			case spec.less(held, b):
				if err := writeEv(held); err != nil {
					return View{}, err
				}
				haveHeld = false
			case spec.less(b, held):
				// The batch row sorts first; held stays for the next comparison.
				if err := writeEv(b); err != nil {
					return View{}, err
				}
				j++
			default:
				// Tie under the view's order: Build's stable sort keeps both rows
				// in arrival order, and the old file arrived before this batch.
				if err := writeEv(held); err != nil {
					return View{}, err
				}
				if err := writeEv(b); err != nil {
					return View{}, err
				}
				j++
				haveHeld = false
			}
		}
	}
	if haveHeld {
		// The batch ran out with held still pending; it belongs at the end.
		if err := writeEv(held); err != nil {
			return View{}, err
		}
	}
	// The old file must hold exactly the recorded count; rows beyond it mean the
	// manifest lies about what the view holds.
	if dec.More() {
		return View{}, fmt.Errorf("%w: index view %s holds more rows than its manifest records", ErrRebuildRequired, spec.file)
	}
	if err := w.Flush(); err != nil {
		return View{}, fmt.Errorf("index: write %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return View{}, fmt.Errorf("index: close %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return View{}, fmt.Errorf("index: rename to %s: %w", path, err)
	}
	ok = true
	return View{ID: spec.id, File: spec.file, Count: count, Root: hex.EncodeToString(h.Sum(nil))}, nil
}

// Build writes the name, claim_id, and tx views and the index manifest into
// dir, then returns the manifest. events is the verified event log for the
// index's coverage; the manifest records the lowest and highest height seen.
func Build(dir string, events []chain.Event) (*Manifest, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("index: create %s: %w", dir, err)
	}

	nameIdx := sortedIndexes(events, func(ev chain.Event) bool { return ev.Name != "" }, lessByName)
	claimIdx := sortedIndexes(events, func(ev chain.Event) bool { return ev.ClaimID != "" }, lessByClaimID)
	txIdx := sortedIndexes(events, func(chain.Event) bool { return true }, lessByTx)

	nameView, err := writeView(dir, "name", nameFile, nameDomain, nameIdx, events)
	if err != nil {
		return nil, err
	}
	claimView, err := writeView(dir, "claim_id", claimIDFile, claimIDDomain, claimIdx, events)
	if err != nil {
		return nil, err
	}
	txView, err := writeView(dir, "tx", txFile, txDomain, txIdx, events)
	if err != nil {
		return nil, err
	}

	manifest := Manifest{Format: Format, EventCount: len(events), Views: []View{nameView, claimView, txView}}
	if len(events) > 0 {
		manifest.From, manifest.To = events[0].Height, events[0].Height
		for _, ev := range events[1:] {
			if ev.Height < manifest.From {
				manifest.From = ev.Height
			}
			if ev.Height > manifest.To {
				manifest.To = ev.Height
			}
		}
	}

	data, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("index: marshal manifest: %w", err)
	}
	if err := writeAtomic(filepath.Join(dir, manifestName), data); err != nil {
		return nil, err
	}
	return &manifest, nil
}

// sortedIndexes returns the positions of the events keep accepts, ordered by
// less. Sorting positions keeps one copy of the event log in memory instead of
// a sorted copy per view.
func sortedIndexes(events []chain.Event, keep func(chain.Event) bool, less func(a, b chain.Event) bool) []int {
	idx := make([]int, 0, len(events))
	for i, ev := range events {
		if keep(ev) {
			idx = append(idx, i)
		}
	}
	sort.SliceStable(idx, func(a, b int) bool { return less(events[idx[a]], events[idx[b]]) })
	return idx
}

func lessByName(a, b chain.Event) bool {
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if a.Height != b.Height {
		return a.Height < b.Height
	}
	return a.TxID < b.TxID
}

func lessByClaimID(a, b chain.Event) bool {
	if a.ClaimID != b.ClaimID {
		return a.ClaimID < b.ClaimID
	}
	if a.Height != b.Height {
		return a.Height < b.Height
	}
	return a.TxID < b.TxID
}

func lessByTx(a, b chain.Event) bool {
	if a.TxID != b.TxID {
		return a.TxID < b.TxID
	}
	if a.Vout != b.Vout {
		return a.Vout < b.Vout
	}
	return a.Height < b.Height
}

func writeView(dir, id, file, domain string, idx []int, events []chain.Event) (View, error) {
	var buf bytes.Buffer
	for _, i := range idx {
		line, err := json.Marshal(events[i])
		if err != nil {
			return View{}, fmt.Errorf("index: marshal event: %w", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	data := buf.Bytes()
	if err := writeAtomic(filepath.Join(dir, file), data); err != nil {
		return View{}, err
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(data)
	return View{ID: id, File: file, Count: len(idx), Root: hex.EncodeToString(h.Sum(nil))}, nil
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("index: write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("index: rename to %s: %w", path, err)
	}
	return nil
}
