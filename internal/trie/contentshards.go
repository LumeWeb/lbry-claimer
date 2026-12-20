package trie

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
)

const (
	contentShardsDirName      = "content-shards"
	contentShardsManifestName = "content-shards-manifest.json"
	contentShardsTempPattern  = ".claimer-content-shards-*"
)

// ContentShardsFormat is written into every content shards manifest. Like the
// range, index, winners, entities, winners shards, and entity shards formats,
// changing it silently invalidates every shard set already written;
// TestCommitmentIdentities pins it. The domain separator below decides which
// slot a content hash lands in, so it is pinned by the same test: changing
// either identity moves every pointer to a different slot.
const (
	ContentShardsFormat = "lbry-content-shards/1"
	contentShardDomain  = "lbry-content/shards/1\n"
)

// contentShardBits is the slot count of the sharded content view:
// 1<<contentShardBits slots. Inference from sampled event rows: pointer rows
// are small (~70 B each) and their count tracks the claims that declare
// content, comparable to the entity view's distinct names; at 16,384 slots one
// slot stays in the few-kilobyte class a reader fetches whole, the same class
// as a winner or entity slot.
const contentShardBits = 14

// ContentPointer is one alias entry of the content view: a content hash and
// the claim that declares it. It never carries the record itself -- readers
// follow the pointer to the entity view under the name, which holds the
// canonical record store. Kind separates equal hex strings from different
// namespaces (the LBRY short-content hash, the generic source-hash field, a
// torrent infohash).
type ContentPointer struct {
	Kind    string `json:"kind"`
	Hash    string `json:"hash"`
	Name    string `json:"name"`
	ClaimID string `json:"claim_id"`
}

// ContentShard locates one slot file inside the content shards directory. File
// is the base name within ContentShardsDir; Count and SHA256 describe its
// contents so a reader verifies a slot before trusting any row from it.
type ContentShard struct {
	Slot   int    `json:"slot"`
	File   string `json:"file"`
	Count  int    `json:"count"`
	SHA256 string `json:"sha256"`
}

// ContentShardsManifest binds the shard set to the checkpoint it was derived
// from, so a restart can tell whether the shards match the trie state on disk.
// Bits records the slot count actually used, which makes the layout
// self-describing: LookupContent resolves a hash with the manifest's bits
// rather than a hardcoded count. Count is the number of pointer rows.
type ContentShardsManifest struct {
	Format     string         `json:"format"`
	Height     int64          `json:"height"`
	TrieHeight int64          `json:"trie_height"`
	TipHash    string         `json:"tip_hash"`
	Bits       int            `json:"bits"`
	Count      int            `json:"count"`
	Slots      []ContentShard `json:"slots"`
}

// ContentShardsDir and ContentShardsManifestPath are where the sharded content
// view lives inside a trie directory, beside the entity shards. Slot files sit
// in their own subdirectory; neither the directory nor the manifest name parses
// as a range, so the range walk skips them with the rest of the trie state.
func ContentShardsDir(dir string) string { return filepath.Join(dir, contentShardsDirName) }
func ContentShardsManifestPath(dir string) string {
	return filepath.Join(dir, contentShardsManifestName)
}

// contentSlot maps a content hash to one of 1<<bits slots by hashing the pinned
// domain together with the hash string. Slot placement keys on the hash alone,
// not the kind: the same hex string in two namespaces lands in one slot, so a
// lookup by hex reads exactly one file and the kind on each row separates the
// namespaces. Its domain differs from the winner and entity views', so the three
// views place their keys independently.
func contentSlot(hash string, bits int) int {
	h := sha256.Sum256([]byte(contentShardDomain + hash))
	return int(binary.BigEndian.Uint16(h[:]) & (uint16(1)<<uint(bits) - 1))
}

// WriteContentShards writes the content view as one file per occupied slot plus
// its manifest into dir, binding them to height, trieHeight, and tipHash. It is
// the cold-path entry point: derive the rows from events in one pass, then
// commit through a fresh set. The daemon holds a ContentShardSet across its run
// instead, adding each range's rows so a checkpoint commits only the slots those
// rows touch. Only claim_name and update_claim events declare content; supports
// and spends carry no distinct pointer. A value that decodes malformed is
// skipped -- the same honesty gap the event log keeps for unparseable claim
// scripts: one odd historical value must not wedge the daemon. Rows are
// deduplicated and sorted by hash, kind, name, and claim id, so a rewrite of
// unchanged coverage commits identical bytes. An unchanged slot keeps the file
// already on disk instead; a slot whose last row left is pruned. The manifest is
// written last so it commits to every slot's sha256; each write is atomic, so a
// crash never leaves a half-written shard set behind a bound manifest.
func WriteContentShards(dir string, events []chain.Event, height, trieHeight int64, tipHash string) (*ContentShardsManifest, error) {
	s := NewContentShardSet()
	s.Add(ContentRowsFrom(events))
	return s.Write(dir, height, trieHeight, tipHash)
}

// ContentRowsFrom decodes each declaring event's value into pointer rows: one row
// per content source the claim declares. Identical rows collapse -- a claim's
// update repeating its original content must not double a pointer. The result is
// sorted by hash, kind, name, and claim id with duplicates adjacent, the shape
// ContentShardSet.Add folds further rows into.
func ContentRowsFrom(events []chain.Event) []ContentPointer {
	var rows []ContentPointer
	for _, ev := range events {
		if (ev.Op != opClaimName && ev.Op != opUpdateClaim) || len(ev.Value) == 0 {
			continue
		}
		m, status := claim.Decode(ev.Value)
		if status != claim.MetaOK || m == nil {
			// Malformed or carrying nothing readable: skipped, not fatal.
			continue
		}
		for _, s := range m.Sources {
			rows = append(rows, ContentPointer{Kind: s.Kind, Hash: s.Hash, Name: ev.Name, ClaimID: ev.ClaimID})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return lessContentPointer(rows[i], rows[j]) })
	deduped := make([]ContentPointer, 0, len(rows))
	for i, r := range rows {
		if i > 0 && r == rows[i-1] {
			continue
		}
		deduped = append(deduped, r)
	}
	return deduped
}

// lessContentPointer is the content view's row order: hash, then kind, name,
// claim id. ContentRowsFrom and ContentShardSet.Add both use it, so buffers
// built across several Adds land in exactly the order one derivation over their
// union would.
func lessContentPointer(a, b ContentPointer) bool {
	if a.Hash != b.Hash {
		return a.Hash < b.Hash
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.ClaimID < b.ClaimID
}

// ContentShardSet accumulates pointer rows per slot so each checkpoint commits
// only the slots its newly added rows touched. Add hashes every row once into
// its slot buffer and keeps the buffer sorted and deduplicated; Write marshals
// and digests only the dirty slots and reuses the previous manifest's entries
// for the clean ones, so a full-chain scan does work linear in each range's new
// rows instead of quadratic in the accumulated coverage. The daemon holds one
// set for its run: startup seeds it from the verified coverage and each range
// adds only that range's rows at its durability boundary.
type ContentShardSet struct {
	slots map[int][]ContentPointer
	dirty map[int]bool
}

// NewContentShardSet returns an empty set ready for Add.
func NewContentShardSet() *ContentShardSet {
	return &ContentShardSet{
		slots: make(map[int][]ContentPointer),
		dirty: make(map[int]bool),
	}
}

// Add folds rows into the set: each row is hashed once into its slot buffer, and
// every touched slot is re-sorted and deduplicated in lessContentPointer order.
// Rows added across several calls end up in exactly the buffers one Add over
// their union would produce -- a claim whose update lands in a later range than
// its original collapses to one pointer there too. An empty add touches nothing.
func (s *ContentShardSet) Add(rows []ContentPointer) {
	touched := make(map[int]struct{}, len(rows))
	for _, row := range rows {
		slot := contentSlot(row.Hash, contentShardBits)
		s.slots[slot] = append(s.slots[slot], row)
		touched[slot] = struct{}{}
	}
	for slot := range touched {
		buf := s.slots[slot]
		sort.Slice(buf, func(i, j int) bool { return lessContentPointer(buf[i], buf[j]) })
		w := 0
		for i := 1; i < len(buf); i++ {
			if buf[i] != buf[w] {
				w++
				buf[w] = buf[i]
			}
		}
		s.slots[slot] = buf[:w+1]
		s.dirty[slot] = true
	}
}

// Write commits the set into dir bound to height, trieHeight, and tipHash: one
// file per occupied slot plus the manifest, written last so it commits to every
// slot's sha256. Only dirty slots are marshalled and digested; a clean slot whose
// file is on disk keeps the entry the previous manifest already recorded. A slot
// whose recomputed bytes match that entry also keeps its file, so an unchanged
// rewrite commits identical bytes; a missing file is rewritten even when its
// recorded sha256 still matches. An externally tampered slot is never repaired
// by an unchanged rewrite -- it fails loudly at lookup until its content changes
// or the view rebuilds, the same contract the entity shards keep. A slot whose
// last row left is pruned; only files matching this writer's own naming are
// removed. Every write is atomic, so a crash never leaves a half-written shard
// set behind a bound manifest, and the dirty flags clear only once the manifest
// commits.
func (s *ContentShardSet) Write(dir string, height, trieHeight int64, tipHash string) (*ContentShardsManifest, error) {
	slots := make([]int, 0, len(s.slots))
	for slot := range s.slots {
		slots = append(slots, slot)
	}
	sort.Ints(slots)

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(ContentShardsDir(dir), 0o755); err != nil {
		return nil, err
	}

	count := 0
	for _, rows := range s.slots {
		count += len(rows)
	}
	m := ContentShardsManifest{
		Format:     ContentShardsFormat,
		Height:     height,
		TrieHeight: trieHeight,
		TipHash:    tipHash,
		Bits:       contentShardBits,
		Count:      count,
	}
	// The previous manifest lets a clean slot keep the file already on disk and
	// its recorded entry instead of committing identical bytes again.
	prev := loadPrevContentShards(dir)

	m.Slots = make([]ContentShard, 0, len(slots))
	for _, slot := range slots {
		rows := s.slots[slot]
		file := contentShardFileName(slot)
		path := filepath.Join(ContentShardsDir(dir), file)
		if !s.dirty[slot] {
			if old, ok := prev[slot]; ok {
				if _, err := os.Stat(path); err == nil {
					m.Slots = append(m.Slots, old)
					continue
				}
			}
		}
		var buf bytes.Buffer
		for _, row := range rows {
			line, err := json.Marshal(row)
			if err != nil {
				return nil, fmt.Errorf("marshal content pointer %q: %w", row.Hash, err)
			}
			buf.Write(line)
			buf.WriteByte('\n')
		}
		data := buf.Bytes()
		sum := sha256.Sum256(data)
		sha := hex.EncodeToString(sum[:])
		// Slot files are written atomically, so a crash cannot leave a partial
		// one behind; when the bytes match what the previous manifest records and
		// the file is present, the existing file is already correct.
		if old, ok := prev[slot]; ok && old.SHA256 == sha {
			if _, err := os.Stat(path); err == nil {
				m.Slots = append(m.Slots, ContentShard{Slot: slot, File: file, Count: len(rows), SHA256: sha})
				continue
			}
		}
		if err := writeFileAtomic(path, data, contentShardsTempPattern); err != nil {
			return nil, err
		}
		m.Slots = append(m.Slots, ContentShard{Slot: slot, File: file, Count: len(rows), SHA256: sha})
	}

	// A slot whose last pointer row left must not keep a file. Prune every slot
	// file absent from the new occupied set so the directory holds exactly one
	// file per occupied slot after this write. Only files matching this writer's
	// own naming are removed; temporary files and anything else are left alone.
	keep := make(map[int]bool, len(slots))
	for _, slot := range slots {
		keep[slot] = true
	}
	entries, err := os.ReadDir(ContentShardsDir(dir))
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		slot, ok := parseContentShardName(e.Name())
		if !ok || keep[slot] {
			continue
		}
		if err := os.Remove(filepath.Join(ContentShardsDir(dir), e.Name())); err != nil {
			return nil, fmt.Errorf("prune stale content shard %q: %w", e.Name(), err)
		}
	}

	md, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal content shards manifest: %w", err)
	}
	if err := writeFileAtomic(ContentShardsManifestPath(dir), md, contentShardsTempPattern); err != nil {
		return nil, err
	}
	s.dirty = make(map[int]bool)
	return &m, nil
}

// contentShardFileName names one slot file. The content view takes the same
// slot count as the entity view, so its names are five digits wide; each view
// owns its own file shape and directory.
func contentShardFileName(slot int) string { return fmt.Sprintf("%05d.jsonl", slot) }

// parseContentShardName reports whether name is this writer's slot file for
// slot. It accepts exactly the five-digit .jsonl shape contentShardFileName
// produces, so temporary files and anything else in the directory are never
// matched.
func parseContentShardName(name string) (int, bool) {
	base := strings.TrimSuffix(name, ".jsonl")
	if base == name || len(base) != 5 {
		return 0, false
	}
	for i := 0; i < len(base); i++ {
		if base[i] < '0' || base[i] > '9' {
			return 0, false
		}
	}
	slot, err := strconv.Atoi(base)
	if err != nil || slot < 0 || slot >= 1<<contentShardBits {
		return 0, false
	}
	return slot, true
}

// loadPrevContentShards reads the manifest already in dir and returns its slots
// keyed by slot number, or nil when there is nothing usable to compare against:
// a missing or unreadable manifest, or one written with a different slot count,
// whose slot numbers would not line up with this layout.
func loadPrevContentShards(dir string) map[int]ContentShard {
	md, err := os.ReadFile(ContentShardsManifestPath(dir))
	if err != nil {
		return nil
	}
	var m ContentShardsManifest
	if err := json.Unmarshal(md, &m); err != nil || m.Bits != contentShardBits {
		return nil
	}
	out := make(map[int]ContentShard, len(m.Slots))
	for _, s := range m.Slots {
		out[s.Slot] = s
	}
	return out
}

// ContentShardsBound reports whether the sharded content view in dir is bound to
// the given checkpoint state: its manifest matches height, trieHeight, and
// tipHash. Like EntityShardsBound it does not re-hash slot files -- that would
// read every shard on every start; LookupContent verifies each slot's sha256
// when a reader fetches it instead. A missing or stale manifest is not bound;
// the daemon rebuilds rather than fails. The daemon never reads shard rows back,
// so nothing decodes them here.
func ContentShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	md, err := os.ReadFile(ContentShardsManifestPath(dir))
	if err != nil {
		return false
	}
	var m ContentShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return false
	}
	return m.Height == height && m.TrieHeight == trieHeight && m.TipHash == tipHash
}

// LookupContent returns every pointer for a content hash from the sharded
// content view in dir: the slots' rows whose hash matches, whichever kind or
// claim declared them. A hash with no pointer -- its slot is empty or holds no
// matching row -- returns nil and no error: readers see no pointer rather than
// a stale one. An error means the shard state is missing, unreadable, or
// tampered with; a slot file whose bytes do not hash to the manifest's sha256
// is never trusted.
func LookupContent(dir, hash string) ([]ContentPointer, error) {
	md, err := os.ReadFile(ContentShardsManifestPath(dir))
	if err != nil {
		return nil, err
	}
	var m ContentShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return nil, fmt.Errorf("decode content shards manifest: %w", err)
	}
	if m.Format != ContentShardsFormat || m.Bits != contentShardBits {
		return nil, fmt.Errorf("content shards manifest format %q bits %d, want %q with %d bits", m.Format, m.Bits, ContentShardsFormat, contentShardBits)
	}
	slot := contentSlot(hash, m.Bits)
	var entry *ContentShard
	for i := range m.Slots {
		if m.Slots[i].Slot == slot {
			entry = &m.Slots[i]
			break
		}
	}
	if entry == nil {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Join(ContentShardsDir(dir), entry.File))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
		return nil, fmt.Errorf("content shard %s hashes to %s, manifest says %s", entry.File, got, entry.SHA256)
	}
	var found []ContentPointer
	count := 0
	dec := json.NewDecoder(bytes.NewReader(data))
	for dec.More() {
		var p ContentPointer
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("decode content pointer row: %w", err)
		}
		count++
		if p.Hash == hash {
			found = append(found, p)
		}
	}
	if count != entry.Count {
		return nil, fmt.Errorf("content shard %s holds %d rows, manifest says %d", entry.File, count, entry.Count)
	}
	return found, nil
}
