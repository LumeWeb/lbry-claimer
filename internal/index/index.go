// Package index builds query views over the event log so the archive can be
// looked up by name, claim ID, or transaction output. The views are derived
// from the verified event log; the log stays the source of truth.
package index

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
