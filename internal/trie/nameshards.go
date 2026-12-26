package trie

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

var nameShardNames = newShardScheme("name")

// NameShardsFormat is written into every name directory manifest. Like the range,
// index, winners, entities, and shard view formats, changing it silently invalidates
// every directory already written; TestCommitmentIdentities pins it. This view has no
// placement domain to pin: the hash-slot views hash a key under their domain to pick
// a slot, while this view lays rows out in one global sort order that its manifest
// records directly. The chunk size is likewise not an identity -- the manifest carries
// the size each directory was packed at, so tuning it rewrites only the directory it
// is applied to and every reader takes the layout from the manifest.
const NameShardsFormat = "lbry-name-shards/1"

// nameChunkSize is the largest body a chunk file carries, in bytes. Research over
// 108,144 distinct names (mean 23.4 bytes) packs a chain-scale directory of a few
// million names into roughly a thousand chunks at this size, so a prefix query costs
// the manifest plus the chunks its run spans. Revisit with measurement once a full
// sync lands.
const nameChunkSize = 128 * 1024

// nameChunkWidth is the digit width of chunk file names. The width is fixed rather
// than derived from the chunk count, so a growing directory never renames a chunk
// file; six digits reach well past any plausible chain-scale directory at this
// chunk size.
const nameChunkWidth = 6

// NamePointer is one entry of the name directory: a claim under a name, with the
// height its newest declaration arrived. Name keeps the claim's exact casing; rows
// sort and match under Unicode-lowercased names so browsing is case-insensitive
// while the record itself is unchanged. ClaimID lets a reader pull the claim's
// record from the views keyed by claim id; Height orders declarations of the same
// claim. One row exists per name and claim id -- the newest declaration wins -- so
// updates collapse instead of duplicating, and every distinct claim ever made under
// a name keeps its own row.
type NamePointer struct {
	Name    string `json:"name"`
	ClaimID string `json:"claim_id"`
	Height  int64  `json:"height"`
}

// NameShardsDir and NameShardsManifestPath are where the name directory lives inside
// a trie directory, beside the channel shards. Chunk files sit in their own
// subdirectory; neither the directory nor the manifest name parses as a range, so
// the range walk skips them with the rest of the trie state.
func NameShardsDir(dir string) string { return filepath.Join(dir, nameShardNames.dirName) }
func NameShardsManifestPath(dir string) string {
	return filepath.Join(dir, nameShardNames.manifestName)
}

// nameShardView configures the shared shard primitives for the name directory. The
// placement fields stay empty because this view never hashes a key into a slot; the
// labels drive the error and header wording of the shared file primitives. Its
// identity is pinned by TestCommitmentIdentities; the state file beside the manifest
// records each chunk's body sha256 from the last commit, and only the daemon reads it.
func nameShardView(dir string) shardView {
	return shardView{
		viewName: "name",
		noun:     "name",
		rowLabel: "name pointer",
		dir:      dir,
		shardDir: NameShardsDir(dir),
		manifest: NameShardsManifestPath(dir),
		state:    filepath.Join(dir, nameShardNames.stateName),
		temp:     nameShardNames.tempPattern,
	}
}

// NameShardsManifest binds a name directory to the checkpoint it was derived from, so
// a restart can tell whether the directory matches the trie state on disk. Count is
// the number of rows and Chunks the number of chunk files; Boundaries carries the
// first name of every chunk in sort order, so a reader locates a prefix's chunks from
// this small manifest alone and fetches only those. ChunkSize records the body limit
// each file was packed to, which makes the layout self-describing. The writer's skip
// decisions live in a state file beside it, which only the daemon reads; losing that
// file costs one full rewrite of the directory, never correctness.
type NameShardsManifest struct {
	Format     string   `json:"format"`
	Height     int64    `json:"height"`
	TrieHeight int64    `json:"trie_height"`
	TipHash    string   `json:"tip_hash"`
	ChunkSize  int      `json:"chunk_size"`
	Chunks     int      `json:"chunks"`
	Count      int      `json:"count"`
	Boundaries []string `json:"boundaries"`
}

// NameRowsFrom derives the directory's rows from events: one row per name and claim
// id, kept at its newest declaration height. Only claim_name and update_claim events
// carry a name; supports, spends, and an event with no name contribute nothing. The
// name comes from the claim itself, so no value decoding happens here -- every era's
// naming events contribute rows. Rows sort by Unicode-lowercased name, then exact
// name, then claim id, then height, which is the order a rewrite commits identically
// and the fold's adjacency depends on.
func NameRowsFrom(events []chain.Event) []NamePointer {
	type key struct {
		name    string
		claimID string
	}
	latest := make(map[key]NamePointer)
	for _, ev := range events {
		if (ev.Op != opClaimName && ev.Op != opUpdateClaim) || ev.Name == "" {
			continue
		}
		k := key{name: ev.Name, claimID: ev.ClaimID}
		if old, ok := latest[k]; !ok || ev.Height > old.Height {
			latest[k] = NamePointer{Name: ev.Name, ClaimID: ev.ClaimID, Height: ev.Height}
		}
	}
	rows := make([]NamePointer, 0, len(latest))
	for _, row := range latest {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return lessNamePointer(rows[i], rows[j]) })
	return rows
}

// lessNamePointer orders rows by Unicode-lowercased name, then exact name, then claim
// id, then height. Lowercasing first is what makes case-insensitive browsing
// contiguous: every casing of a name sorts inside one run, and an exact-case query
// still resolves through the same order because its own lowercase form locates the
// run. Rows are distinct after the fold, so this order is total.
func lessNamePointer(a, b NamePointer) bool {
	la, lb := strings.ToLower(a.Name), strings.ToLower(b.Name)
	if la != lb {
		return la < lb
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if a.ClaimID != b.ClaimID {
		return a.ClaimID < b.ClaimID
	}
	return a.Height < b.Height
}

// NameShardSet accumulates name pointers across ranges so each checkpoint commits the
// directory bound to its checkpoint state. Rows added across several calls end up in
// exactly the buffers one derivation over their union would produce: every add re-sorts
// the whole set and folds each name and claim id to its newest declaration, so a claim
// whose update lands in a later range than its original collapses there too. The layout
// is position-global -- inserting a name shifts the chunks after it -- so a commit
// re-packs the whole directory and skips only the chunk files whose bytes are
// unchanged, the same skip discipline the slot views apply per file. At chain scale
// that re-pack costs O(directory) per commit; the winners and entities files carry the
// same class of cost today, pending measurement.
type NameShardSet struct {
	rows []NamePointer
}

// NewNameShardSet returns an empty set ready for Add.
func NewNameShardSet() *NameShardSet { return &NameShardSet{} }

// Add folds rows into the set: the batch joins the set, the whole set re-sorts in
// lessNamePointer order, and one row is kept per name and claim id -- the newest
// height wins. An empty add touches nothing.
func (s *NameShardSet) Add(rows []NamePointer) {
	if len(rows) == 0 {
		return
	}
	s.rows = append(s.rows, rows...)
	sort.Slice(s.rows, func(i, j int) bool { return lessNamePointer(s.rows[i], s.rows[j]) })
	// Sorted by height within each name and claim id, the newest declaration is the
	// last of each adjacent run; keep it and drop the superseded earlier rows.
	w := 0
	for i := range s.rows {
		if i+1 < len(s.rows) && s.rows[i+1].Name == s.rows[i].Name && s.rows[i+1].ClaimID == s.rows[i].ClaimID {
			continue
		}
		s.rows[w] = s.rows[i]
		w++
	}
	s.rows = s.rows[:w]
}

// Write packs the set into chunk files of at most nameChunkSize body bytes each, writes
// a state file recording every chunk's body sha256, and writes the manifest last, so a
// bound manifest always has its chunks behind it. Only chunks whose rendered bytes hash
// to something other than what the state already records are written; a chunk whose
// file is present with the recorded sha256 keeps that file, tampered files included --
// an unchanged rewrite never repairs them, they fail loudly at lookup until their
// content changes or the directory rebuilds. Chunks past the new count are pruned; only
// files matching this writer's own naming are removed, so temporary files and anything
// else in the directory are left alone. Every write is atomic, so a crash never leaves
// a half-written directory behind a bound manifest.
func (s *NameShardSet) Write(dir string, height, trieHeight int64, tipHash string) (*NameShardsManifest, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(NameShardsDir(dir), 0o755); err != nil {
		return nil, err
	}
	v := nameShardView(dir)
	chunks, boundaries, err := packNameChunks(s.rows)
	if err != nil {
		return nil, err
	}

	prev := loadNameShardState(v.state)
	state := make(map[string]string, len(chunks))
	for i, rows := range chunks {
		file := nameChunkFileName(i)
		path := filepath.Join(v.shardDir, file)
		data, sha, err := renderSlotFile(v, rows, func(p NamePointer) string { return p.Name })
		if err != nil {
			return nil, err
		}
		// Chunk files are written atomically, so a crash cannot leave a partial one
		// behind; when the state records this chunk's sha256 and the file is present,
		// the existing file already commits identical bytes -- including a tampered
		// one an unchanged rewrite must not repair.
		if old, ok := prev[file]; ok && old == sha {
			if _, err := os.Stat(path); err == nil {
				state[file] = sha
				continue
			}
		}
		if err := writeFileAtomic(path, data, v.temp); err != nil {
			return nil, err
		}
		state[file] = sha
	}

	// A chunk past the new count must not keep a file. Prune every chunk file whose
	// index is beyond the packed set so the directory holds exactly one file per
	// chunk after this write. Only files matching this writer's own naming are
	// removed; temporary files and anything else are left alone.
	entries, err := os.ReadDir(v.shardDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		idx, ok := parseNameChunkFileName(e.Name())
		if !ok || idx < len(chunks) {
			continue
		}
		if err := os.Remove(filepath.Join(v.shardDir, e.Name())); err != nil {
			return nil, fmt.Errorf("prune stale name chunk %q: %w", e.Name(), err)
		}
	}

	sd, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("marshal name shard state: %w", err)
	}
	if err := writeFileAtomic(v.state, sd, v.temp); err != nil {
		return nil, err
	}

	m := NameShardsManifest{
		Format:     NameShardsFormat,
		Height:     height,
		TrieHeight: trieHeight,
		TipHash:    tipHash,
		ChunkSize:  nameChunkSize,
		Chunks:     len(chunks),
		Count:      len(s.rows),
		Boundaries: boundaries,
	}
	md, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal name shards manifest: %w", err)
	}
	if err := writeFileAtomic(v.manifest, md, v.temp); err != nil {
		return nil, err
	}
	return &m, nil
}

// WriteNameShards writes the name directory into dir, binding it to height, trieHeight,
// and tipHash. It is the cold-path entry point: derive the rows from events in one
// pass, then commit through a fresh set. The daemon holds a NameShardSet across its run
// instead, adding each range's rows so a checkpoint commits the directory bound to that
// range's state.
func WriteNameShards(dir string, events []chain.Event, height, trieHeight int64, tipHash string) (*NameShardsManifest, error) {
	s := NewNameShardSet()
	s.Add(NameRowsFrom(events))
	return s.Write(dir, height, trieHeight, tipHash)
}

// MergeNameShards folds rows into the name directory already on disk in dir,
// bound to height, trieHeight, and tipHash. The layout is position-global, so a
// fold re-packs every chunk from the first changed one; existing chunks stream
// one at a time -- each verified against its own header -- and merge with the
// batch under lessNamePointer, keeping the newest declaration per name and claim
// id exactly as NameShardSet.Add folds them. Chunk files whose rendered bytes
// hash to what the state records keep their file; chunks past the new count are
// pruned. An empty rows slice rebinds the manifest from the directory's existing
// manifest without touching chunks when one is readable; otherwise it repacks
// what is on disk, so a commit with no new names never re-reads the directory.
// A chunk that fails its header check, or one recorded occupied whose file is
// gone, fails with ErrShardStateUnusable: only WriteNameShards over the full row
// set can vouch for those bytes.
func MergeNameShards(dir string, rows []NamePointer, height, trieHeight int64, tipHash string) (*NameShardsManifest, error) {
	v := nameShardView(dir)
	if err := os.MkdirAll(v.dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(v.shardDir, 0o755); err != nil {
		return nil, err
	}

	if len(rows) == 0 {
		// Rebinding a checkpoint over chunks that are not on disk would declare a
		// bound view readers cannot resolve; refuse so the caller falls back to a
		// full rewrite over verified coverage, as the shard views do.
		prev := loadNameShardState(v.state)
		for file := range prev {
			if _, err := os.Stat(filepath.Join(v.shardDir, file)); err != nil {
				return nil, fmt.Errorf("%w: recorded name shard %q is missing", ErrShardStateUnusable, file)
			}
		}
		if md, err := os.ReadFile(v.manifest); err == nil {
			var m NameShardsManifest
			if json.Unmarshal(md, &m) == nil && m.Format == NameShardsFormat && m.Chunks >= 0 {
				m.Height, m.TrieHeight, m.TipHash = height, trieHeight, tipHash
				md, err := json.Marshal(m)
				if err != nil {
					return nil, fmt.Errorf("marshal name shards manifest: %w", err)
				}
				if err := writeFileAtomic(v.manifest, md, v.temp); err != nil {
					return nil, err
				}
				return &m, nil
			}
		}
		// No readable manifest to rebind: fall through and repack what is on disk.
	}

	prev := loadNameShardState(v.state)

	entries, err := os.ReadDir(v.shardDir)
	if err != nil {
		return nil, err
	}
	onDisk := make([]int, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		idx, ok := parseNameChunkFileName(e.Name())
		if !ok {
			continue
		}
		onDisk = append(onDisk, idx)
	}
	sort.Ints(onDisk)

	// Every chunk the state recorded occupied must still be on disk: a chunk that
	// went missing is data loss the merge cannot paper over.
	seen := make(map[int]bool, len(onDisk))
	for _, idx := range onDisk {
		seen[idx] = true
	}
	for file := range prev {
		idx, ok := parseNameChunkFileName(file)
		if !ok || seen[idx] {
			continue
		}
		return nil, fmt.Errorf("%w: name chunk %s recorded occupied but missing", ErrShardStateUnusable, file)
	}

	// Batch: sorted and folded under the directory's invariant -- one row per name
	// and claim id at its newest declaration.
	batch := make([]NamePointer, len(rows))
	copy(batch, rows)
	sort.SliceStable(batch, func(i, j int) bool { return lessNamePointer(batch[i], batch[j]) })
	w := 0
	for i := range batch {
		if i+1 < len(batch) && batch[i+1].Name == batch[i].Name && batch[i+1].ClaimID == batch[i].ClaimID {
			continue
		}
		batch[w] = batch[i]
		w++
	}
	batch = batch[:w]

	state := make(map[string]string, len(onDisk)+len(batch))
	var boundaries []string
	count := 0
	chunkNo := 0
	var cur []NamePointer
	curSize := 0

	flush := func() error {
		if len(cur) == 0 {
			return nil
		}
		boundaries = append(boundaries, cur[0].Name)
		file := nameChunkFileName(chunkNo)
		path := filepath.Join(v.shardDir, file)
		data, sha, err := renderSlotFile(v, cur, func(p NamePointer) string { return p.Name })
		if err != nil {
			return err
		}
		// A chunk whose bytes match what the state records keeps its file, tampered
		// files included -- an unchanged repack never repairs them.
		if old, ok := prev[file]; ok && old == sha {
			if _, err := os.Stat(path); err == nil {
				state[file] = sha
				cur = nil
				curSize = 0
				chunkNo++
				return nil
			}
		}
		if err := writeFileAtomic(path, data, v.temp); err != nil {
			return err
		}
		state[file] = sha
		cur = nil
		curSize = 0
		chunkNo++
		return nil
	}

	emit := func(row NamePointer) error {
		line, err := json.Marshal(row)
		if err != nil {
			return fmt.Errorf("marshal name pointer %q: %w", row.Name, err)
		}
		n := len(line) + 1
		if len(cur) > 0 && curSize+n > nameChunkSize {
			if err := flush(); err != nil {
				return err
			}
		}
		cur = append(cur, row)
		curSize += n
		count++
		return nil
	}

	// Stream existing chunks in order against the batch: a two-way merge under the
	// directory's total order, so memory stays bounded by one chunk plus the batch.
	ci := 0
	var chunkRows []NamePointer
	cp := 0
	loadChunk := func() error {
		chunkRows = nil
		cp = 0
		if ci >= len(onDisk) {
			return nil
		}
		idx := onDisk[ci]
		ci++
		file := nameChunkFileName(idx)
		data, err := os.ReadFile(filepath.Join(v.shardDir, file))
		if err != nil {
			return fmt.Errorf("read name chunk %d: %w", idx, err)
		}
		rows, err := readSlotRows[NamePointer](v, file, data)
		if err != nil {
			return fmt.Errorf("%w: name chunk %q: %v", ErrShardStateUnusable, file, err)
		}
		chunkRows = rows
		return nil
	}
	if err := loadChunk(); err != nil {
		return nil, err
	}
	j := 0
	for cp < len(chunkRows) || j < len(batch) {
		if cp >= len(chunkRows) && ci < len(onDisk) {
			if err := loadChunk(); err != nil {
				return nil, err
			}
			continue
		}
		switch {
		case cp >= len(chunkRows):
			if err := emit(batch[j]); err != nil {
				return nil, err
			}
			j++
		case j >= len(batch):
			if err := emit(chunkRows[cp]); err != nil {
				return nil, err
			}
			cp++
		default:
			a, b := chunkRows[cp], batch[j]
			if a.Name == b.Name && a.ClaimID == b.ClaimID {
				// Same name and claim id: the newest declaration wins, exactly as
				// NameShardSet.Add folds it; equal heights are byte-identical rows.
				// Each stream holds at most one row per group, so both leave the
				// frontier and a re-fold never leaves a superseded row behind.
				if b.Height >= a.Height {
					if err := emit(b); err != nil {
						return nil, err
					}
				} else {
					if err := emit(a); err != nil {
						return nil, err
					}
				}
				j++
				cp++
				continue
			}
			switch {
			case lessNamePointer(a, b):
				if err := emit(a); err != nil {
					return nil, err
				}
				cp++
			default:
				if err := emit(b); err != nil {
					return nil, err
				}
				j++
			}
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}

	// Prune chunks past the new count, exactly as NameShardSet.Write does: only
	// files matching this writer's own naming are removed; temporary files and
	// anything else in the directory are left alone.
	entries, err = os.ReadDir(v.shardDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		idx, ok := parseNameChunkFileName(e.Name())
		if !ok || idx < chunkNo {
			continue
		}
		if err := os.Remove(filepath.Join(v.shardDir, e.Name())); err != nil {
			return nil, fmt.Errorf("prune stale name chunk %q: %w", e.Name(), err)
		}
	}

	sd, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("marshal name shard state: %w", err)
	}
	if err := writeFileAtomic(v.state, sd, v.temp); err != nil {
		return nil, err
	}

	m := NameShardsManifest{
		Format:     NameShardsFormat,
		Height:     height,
		TrieHeight: trieHeight,
		TipHash:    tipHash,
		ChunkSize:  nameChunkSize,
		Chunks:     chunkNo,
		Count:      count,
		Boundaries: boundaries,
	}
	md, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal name shards manifest: %w", err)
	}
	if err := writeFileAtomic(v.manifest, md, v.temp); err != nil {
		return nil, err
	}
	return &m, nil
}

// packNameChunks walks the sorted rows into chunk files of at most nameChunkSize body
// bytes each and returns the first name of every chunk as the boundary list. The first
// row always opens a chunk even if it alone would exceed the limit; no single row
// approaches that size, so this is defensive only.
func packNameChunks(rows []NamePointer) ([][]NamePointer, []string, error) {
	var chunks [][]NamePointer
	var boundaries []string
	var cur []NamePointer
	curSize := 0
	for _, row := range rows {
		line, err := json.Marshal(row)
		if err != nil {
			return nil, nil, fmt.Errorf("marshal name pointer %q: %w", row.Name, err)
		}
		n := len(line) + 1
		if len(cur) > 0 && curSize+n > nameChunkSize {
			chunks = append(chunks, cur)
			boundaries = append(boundaries, cur[0].Name)
			cur = nil
			curSize = 0
		}
		cur = append(cur, row)
		curSize += n
	}
	if len(cur) > 0 {
		chunks = append(chunks, cur)
		boundaries = append(boundaries, cur[0].Name)
	}
	return chunks, boundaries, nil
}

// nameChunkFileName names one chunk file: its index zero-padded to the layout's width.
// The shape is derived from nameChunkWidth, never hardcoded per call site.
func nameChunkFileName(chunk int) string {
	return fmt.Sprintf("%0"+strconv.Itoa(nameChunkWidth)+"d%s", chunk, slotFileExt)
}

// parseNameChunkFileName reports whether name is a chunk file for this layout. It
// accepts exactly the shape nameChunkFileName produces, so names from another layout,
// temporary files, and anything else in the directory are never matched.
func parseNameChunkFileName(name string) (int, bool) {
	base := strings.TrimSuffix(name, slotFileExt)
	if base == name || len(base) != nameChunkWidth {
		return 0, false
	}
	for i := 0; i < len(base); i++ {
		if base[i] < '0' || base[i] > '9' {
			return 0, false
		}
	}
	idx, err := strconv.Atoi(base)
	if err != nil {
		return 0, false
	}
	return idx, true
}

// loadNameShardState reads the writer-side state file and returns each chunk's recorded
// body sha256, or nil when there is nothing usable to compare against: a missing,
// unreadable, or malformed file. Losing it costs one full rewrite of the directory,
// never correctness -- every chunk simply commits its bytes again.
func loadNameShardState(path string) map[string]string {
	md, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var raw map[string]string
	if err := json.Unmarshal(md, &raw); err != nil {
		return nil
	}
	return raw
}

// LookupNames resolves a name prefix through the directory: it fetches the manifest,
// checks the format, locates the chunks a case-insensitive prefix run spans from the
// boundary list, reads and verifies each of those chunk files against its own header,
// and returns the rows whose lowercased name carries the prefix. Exact casing is
// preserved in the rows; matching happens under Unicode lowercase, so a query in any
// casing finds every casing of a name. A prefix that matches nothing reads as no rows
// rather than an error; a chunk file missing under a declared directory, or one whose
// body does not hash to its header's sha256, fails loudly instead of being trusted,
// because a silently truncated listing would misreport the chain.
func LookupNames(dir, prefix string) ([]NamePointer, error) {
	md, err := os.ReadFile(NameShardsManifestPath(dir))
	if err != nil {
		return nil, err
	}
	var m NameShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return nil, fmt.Errorf("decode name shards manifest: %w", err)
	}
	if m.Format != NameShardsFormat {
		return nil, fmt.Errorf("name shards manifest format %q, want %q", m.Format, NameShardsFormat)
	}
	q := strings.ToLower(prefix)
	// The boundary list is sorted under the same lowercase order the rows use, so a
	// binary search locates the chunk holding the run's first row: the last boundary
	// at or below the query opens the walk, and every later chunk joins only while its
	// own first name still carries the prefix. Rows before that boundary sit at or
	// below the query and cannot carry it.
	start := 0
	if i := sort.Search(len(m.Boundaries), func(j int) bool {
		return strings.ToLower(m.Boundaries[j]) > q
	}); i > 0 {
		start = i - 1
	}
	v := nameShardView(dir)
	var found []NamePointer
	for c := start; c < m.Chunks; c++ {
		if c > start && !hasNamePrefix(m.Boundaries[c], q) {
			break // the run ended: later chunks only sort higher
		}
		file := nameChunkFileName(c)
		data, err := os.ReadFile(filepath.Join(v.shardDir, file))
		if err != nil {
			return nil, fmt.Errorf("read name chunk %d: %w", c, err)
		}
		rows, err := readSlotRows[NamePointer](v, file, data)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if hasNamePrefix(row.Name, q) {
				found = append(found, row)
			}
		}
	}
	return found, nil
}

// hasNamePrefix reports whether name carries the lowercased query prefix under Unicode
// lowercase, the same normalization lessNamePointer sorts by.
func hasNamePrefix(name, lowerQuery string) bool {
	return strings.HasPrefix(strings.ToLower(name), lowerQuery)
}

// NameShardsBound reports whether the name directory's manifest in dir is bound
// to the given checkpoint state.
func NameShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	return boundTriple(NameShardsManifestPath(dir), height, trieHeight, tipHash)
}

// ResetNameShards removes the manifest, writer state, and chunk directory so a
// rebuild folds verified coverage from nothing.
func ResetNameShards(dir string) error { return resetShardArtifacts(nameShardView(dir)) }
