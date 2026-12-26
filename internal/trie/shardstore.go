package trie

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// slotFileExt is the extension every shard view's slot files carry.
const slotFileExt = ".jsonl"

// ShardManifest binds a sharded view to the checkpoint it was derived from, so
// a restart can tell whether the shards match the trie state on disk. Bits
// records the slot count actually used, which makes the layout self-describing:
// every lookup resolves a key with the manifest's bits rather than a hardcoded
// count. Count is the number of rows and Slots the number of occupied slots.
// The manifest carries no per-slot index -- each slot file describes itself --
// so a lookup fetches this small manifest and one slot, never an index sized
// by the slot count. The writer's skip decisions live in a state file beside
// it, which only the daemon reads; losing that file costs one full rewrite of
// the shard set, never correctness.
type ShardManifest struct {
	Format     string `json:"format"`
	Height     int64  `json:"height"`
	TrieHeight int64  `json:"trie_height"`
	TipHash    string `json:"tip_hash"`
	Bits       int    `json:"bits"`
	Count      int    `json:"count"`
	Slots      int    `json:"slots"`
}

// slotHeader is the first line of every slot file: it describes the body that
// follows, so a reader verifies a slot from the file alone without fetching any
// index that grows with the slot count. SHA256 covers the body bytes exactly;
// Count is the number of rows in the body.
type slotHeader struct {
	Count  int    `json:"count"`
	SHA256 string `json:"sha256"`
}

// shardView configures the shared primitives for one view: its identities (all
// pinned by TestCommitmentIdentities), where its artifacts live, and the words
// its error messages use. A view is a row type plus one of these; nothing here
// dispatches on a view at runtime.
type shardView struct {
	viewName string // manifest messages, e.g. "winners"
	noun     string // slot-file messages, e.g. "winner"
	rowLabel string // row messages, e.g. "content pointer"
	domain   string // placement domain: hashed with the key into a slot
	bits     int    // slot count is 1<<bits; also pins the file-name width
	format   string // written into every manifest
	dir      string // trie directory: manifest and state live here
	shardDir string // slot files directory
	manifest string // slim manifest path
	state    string // writer-side state file path
	temp     string // temp-file pattern for atomic writes
}

// shardSlot maps a key to one of 1<<bits slots by hashing the view's pinned
// domain together with the key. The mask is an untyped constant so bits=16
// fills all sixteen bits of the word read from the digest. The same key always
// lands in the same slot, which is what lets a reader find a row without
// scanning every slot. Every view's domain differs from every other's, so the
// views place their keys independently.
func shardSlot(domain, key string, bits int) int {
	h := sha256.Sum256([]byte(domain + key))
	return int(binary.BigEndian.Uint16(h[:]) & uint16(1<<uint(bits)-1))
}

// groupShards places every row into the slot its key hashes to, preserving row
// order within each slot, so a view's rows reach commitShards grouped in the
// order its writer intends. The winner view builds its own groups: it walks
// names in sorted order so rows inside a slot stay alphabetical.
func groupShards[T any](rows []T, domain string, bits int, key func(T) string) map[int][]T {
	bySlot := make(map[int][]T)
	for _, row := range rows {
		slot := shardSlot(domain, key(row), bits)
		bySlot[slot] = append(bySlot[slot], row)
	}
	return bySlot
}

// slotWidth is the digit width of the largest slot index for the given bit
// count, so file names sort in slot order.
func slotWidth(bits int) int { return len(strconv.Itoa(1 << bits)) }

// shardFileName names one slot file for the given layout: the slot zero-padded
// to the layout's width. Each view owns its own directory and bit count; the
// shape is derived from the bits, never hardcoded per view.
func shardFileName(bits, slot int) string {
	return fmt.Sprintf("%0"+strconv.Itoa(slotWidth(bits))+"d%s", slot, slotFileExt)
}

// parseShardFileName reports whether name is a slot file for the given layout.
// It accepts exactly the shape shardFileName produces for those bits, so names
// from another layout, temporary files, and anything else in the directory are
// never matched.
func parseShardFileName(name string, bits int) (int, bool) {
	base := strings.TrimSuffix(name, slotFileExt)
	if base == name || len(base) != slotWidth(bits) {
		return 0, false
	}
	for i := 0; i < len(base); i++ {
		if base[i] < '0' || base[i] > '9' {
			return 0, false
		}
	}
	slot, err := strconv.Atoi(base)
	if err != nil || slot < 0 || slot >= 1<<bits {
		return 0, false
	}
	return slot, true
}

// renderSlotFile renders one slot's rows into a self-describing file: a header
// line carrying the row count and the body's sha256, then the rows as JSON
// lines in the order given. It returns the full file bytes and the body sha256.
func renderSlotFile[T any](v shardView, rows []T, rowKey func(T) string) ([]byte, string, error) {
	var body bytes.Buffer
	for _, row := range rows {
		line, err := json.Marshal(row)
		if err != nil {
			return nil, "", fmt.Errorf("marshal %s %q: %w", v.rowLabel, rowKey(row), err)
		}
		body.Write(line)
		body.WriteByte('\n')
	}
	data := body.Bytes()
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	header, err := json.Marshal(slotHeader{Count: len(rows), SHA256: sha})
	if err != nil {
		return nil, "", fmt.Errorf("marshal %s shard header: %w", v.noun, err)
	}
	full := make([]byte, 0, len(header)+1+len(data))
	full = append(full, header...)
	full = append(full, '\n')
	full = append(full, data...)
	return full, sha, nil
}

// readSlotRows verifies a slot file against its own header and decodes its
// body: the header line must parse, the body must hash to the sha256 the header
// records, and the decoded rows must match its count. A file that fails any of
// these is never trusted.
func readSlotRows[T any](v shardView, file string, data []byte) ([]T, error) {
	split := bytes.IndexByte(data, '\n')
	if split < 0 {
		return nil, fmt.Errorf("%s shard %s has no self-descriptor line", v.noun, file)
	}
	var header slotHeader
	if err := json.Unmarshal(data[:split], &header); err != nil {
		return nil, fmt.Errorf("decode %s shard %s header: %w", v.noun, file, err)
	}
	body := data[split+1:]
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); got != header.SHA256 {
		return nil, fmt.Errorf("%s shard %s hashes to %s, its header says %s", v.noun, file, got, header.SHA256)
	}
	var rows []T
	dec := json.NewDecoder(bytes.NewReader(body))
	for dec.More() {
		var row T
		if err := dec.Decode(&row); err != nil {
			return nil, fmt.Errorf("decode %s row: %w", v.rowLabel, err)
		}
		rows = append(rows, row)
	}
	if len(rows) != header.Count {
		return nil, fmt.Errorf("%s shard %s holds %d rows, its header says %d", v.noun, file, len(rows), header.Count)
	}
	return rows, nil
}

// ErrShardStateUnusable marks writer state the incremental commit path cannot
// vouch for: legacy-shaped, missing over existing slot files, or holding a slot
// outside the layout. Callers fall back to a full rewrite from verified coverage,
// which costs one rewrite and never correctness.
var ErrShardStateUnusable = errors.New("writer state unusable")

// slotState is one occupied slot as recorded by the counted writer state: the
// body sha256 of its file plus the row count it holds. The count lets a merge
// commit keep manifest totals exact without re-reading untouched slots. A
// legacy-shaped state file (plain sha strings) carries no counts and is not
// usable incrementally -- only a full rewrite can vouch for those rows.
type slotState struct {
	SHA256 string `json:"sha"`
	Count  int    `json:"count"`
}

// loadShardState reads a view's writer-side state file and returns each occupied
// slot's recorded body sha256, or nil when there is nothing usable to compare
// against: a missing, unreadable, or malformed state file, or one holding a
// slot outside this layout. Losing it costs one full rewrite of the shard set,
// never correctness -- every slot then simply commits its bytes again.
func loadShardState(path string, bits int) map[int]string {
	md, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(md, &raw); err != nil {
		return nil
	}
	out := make(map[int]string, len(raw))
	for k, val := range raw {
		slot, err := strconv.Atoi(k)
		if err != nil || slot < 0 || slot >= 1<<bits {
			return nil
		}
		// A legacy state file holds plain sha strings; the counted shape is an
		// object. Both parse here -- this reader only promises the shas.
		var legacy string
		if json.Unmarshal(val, &legacy) == nil {
			out[slot] = legacy
			continue
		}
		var st slotState
		if json.Unmarshal(val, &st) != nil || st.SHA256 == "" {
			return nil
		}
		out[slot] = st.SHA256
	}
	return out
}

// loadShardStateEntries reads a view's writer-side state in its counted shape:
// each occupied slot's body sha256 and row count. It reports false when the
// state is missing, malformed, legacy-shaped (plain shas without counts), or
// holds a slot outside the layout; callers then either start a fresh empty set
// (no slot files exist) or fall back to a full rewrite.
func loadShardStateEntries(path string, bits int) (map[int]slotState, bool) {
	md, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(md, &raw); err != nil {
		return nil, false
	}
	out := make(map[int]slotState, len(raw))
	for k, val := range raw {
		slot, err := strconv.Atoi(k)
		if err != nil || slot < 0 || slot >= 1<<bits {
			return nil, false
		}
		var st slotState
		if json.Unmarshal(val, &st) != nil || st.SHA256 == "" || st.Count < 0 {
			return nil, false
		}
		out[slot] = st
	}
	return out, true
}

// shardDirHasSlotFiles reports whether the directory holds any file that parses
// as one of this layout's slot files. It separates a genuinely fresh set (no
// state, no slots) from an existing set whose state went missing or legacy.
func shardDirHasSlotFiles(dir string, bits int) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseShardFileName(e.Name(), bits); ok {
			return true
		}
	}
	return false
}

// commitShards writes the shard set into v: one self-describing file per
// occupied slot, a state file recording every occupied slot's body sha256 for
// the next commit's skip decisions, and the slim manifest last, so a bound
// manifest always has its slots behind it. Only dirty slots are marshalled and
// digested; a nil dirty map means every slot is dirty, as a cold write passes.
// A clean slot whose file is on disk keeps it as-is, tampered files included --
// an unchanged rewrite never repairs them; they fail loudly at lookup until
// their content changes or the view rebuilds. A dirty slot whose rendered bytes
// hash to what the state already records also keeps its file, so an unchanged
// rewrite commits identical bytes; a missing file is rewritten even when the
// recorded sha256 still matches. A slot whose last row left is pruned; only
// files matching this writer's own naming are removed, so temporary files and
// anything else in the directory are left alone. Every write is atomic, so a
// crash never leaves a half-written shard set behind a bound manifest. Slots
// iterate in ascending order so the write order is deterministic.
func commitShards[T any](v shardView, slots map[int][]T, dirty map[int]bool, height, trieHeight int64, tipHash string, rowKey func(T) string) (*ShardManifest, error) {
	if err := os.MkdirAll(v.dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(v.shardDir, 0o755); err != nil {
		return nil, err
	}

	sorted := slices.Sorted(maps.Keys(slots))

	count := 0
	for _, rows := range slots {
		count += len(rows)
	}

	prev, _ := loadShardStateEntries(v.state, v.bits)
	state := make(map[int]slotState, len(slots))

	for _, slot := range sorted {
		rows := slots[slot]
		file := shardFileName(v.bits, slot)
		path := filepath.Join(v.shardDir, file)
		if dirty != nil && !dirty[slot] {
			if old, ok := prev[slot]; ok && old.SHA256 != "" {
				if _, err := os.Stat(path); err == nil {
					state[slot] = slotState{SHA256: old.SHA256, Count: len(rows)}
					continue
				}
			}
		}
		data, sha, err := renderSlotFile(v, rows, rowKey)
		if err != nil {
			return nil, err
		}
		// Slot files are written atomically, so a crash cannot leave a partial
		// one behind; when the state records this slot's sha256 and the file is
		// present, the existing file already commits identical bytes -- including
		// a tampered one an unchanged rewrite must not repair.
		if old, ok := prev[slot]; ok && old.SHA256 == sha {
			if _, err := os.Stat(path); err == nil {
				state[slot] = slotState{SHA256: sha, Count: len(rows)}
				continue
			}
		}
		if err := writeFileAtomic(path, data, v.temp); err != nil {
			return nil, err
		}
		state[slot] = slotState{SHA256: sha, Count: len(rows)}
	}

	// A slot whose last row left must not keep a file. Prune every slot file
	// absent from the new occupied set so the directory holds exactly one file
	// per occupied slot after this write. Only files matching this writer's own
	// naming are removed; temporary files and anything else are left alone.
	entries, err := os.ReadDir(v.shardDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		slot, ok := parseShardFileName(e.Name(), v.bits)
		if !ok {
			continue
		}
		if _, occupied := slots[slot]; occupied {
			continue
		}
		if err := os.Remove(filepath.Join(v.shardDir, e.Name())); err != nil {
			return nil, fmt.Errorf("prune stale %s shard %q: %w", v.noun, e.Name(), err)
		}
	}

	sd, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("marshal %s shard state: %w", v.viewName, err)
	}
	if err := writeFileAtomic(v.state, sd, v.temp); err != nil {
		return nil, err
	}

	m := ShardManifest{
		Format:     v.format,
		Height:     height,
		TrieHeight: trieHeight,
		TipHash:    tipHash,
		Bits:       v.bits,
		Count:      count,
		Slots:      len(sorted),
	}
	md, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal %s shards manifest: %w", v.viewName, err)
	}
	if err := writeFileAtomic(v.manifest, md, v.temp); err != nil {
		return nil, err
	}
	return &m, nil
}

// loadSlotRowsFile reads and verifies one slot file of v through readSlotRows:
// a missing file reads as no rows, and a file that fails its own header check is
// reported as ErrShardStateUnusable so the caller falls back to a full rewrite
// rather than trusting partial rows.
func loadSlotRowsFile[T any](v shardView, slot int) ([]T, error) {
	file := shardFileName(v.bits, slot)
	data, err := os.ReadFile(filepath.Join(v.shardDir, file))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s shard %q: %w", v.noun, file, err)
	}
	rows, err := readSlotRows[T](v, file, data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s shard %q: %v", ErrShardStateUnusable, v.noun, file, err)
	}
	return rows, nil
}

// mergeCommitShards commits rows into the shard set already on disk in v: only
// the slots the rows touch are read back (verified against their own headers),
// folded with fold under the view's invariant, and rewritten; untouched occupied
// slots keep their files and contribute their recorded counts to the manifest.
// B is the batch row type the caller hands in (it places each row into its slot
// via slotKey); A is the file row type the slot stores (rendered with fileKey).
// Most views have A == B; the winner view folds WinnerDelta batches into Winner
// rows. Pruning runs over the union of previously occupied and touched slots, so
// a slot whose last row left never keeps a file. The state file records every
// occupied slot with its count, and the slim manifest is written last, exactly
// as commitShards does.
//
// A writer state that is missing over existing slot files, legacy-shaped, or
// corrupt fails with ErrShardStateUnusable before anything is written: only a
// full rewrite can vouch for those rows. An empty rows slice touches nothing and
// rebinds the manifest to the new checkpoint state.
func mergeCommitShards[A, B any](v shardView, rows []B, fold func(existing []A, batch []B) []A, height, trieHeight int64, tipHash string, slotKey func(B) string, fileKey func(A) string) (*ShardManifest, error) {
	if err := os.MkdirAll(v.dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(v.shardDir, 0o755); err != nil {
		return nil, err
	}
	prev, ok := loadShardStateEntries(v.state, v.bits)
	if !ok {
		if shardDirHasSlotFiles(v.shardDir, v.bits) {
			return nil, fmt.Errorf("%w: %s writer state missing or legacy-shaped while slot files exist", ErrShardStateUnusable, v.viewName)
		}
		prev = map[int]slotState{}
	}
	batches := groupShards(rows, v.domain, v.bits, slotKey)
	touched := slices.Sorted(maps.Keys(batches))

	newState := make(map[int]slotState, len(prev)+len(touched))
	count := 0
	for slot, st := range prev {
		if _, isTouched := batches[slot]; isTouched {
			continue
		}
		file := shardFileName(v.bits, slot)
		if _, err := os.Stat(filepath.Join(v.shardDir, file)); err != nil {
			return nil, fmt.Errorf("%w: %s slot %s recorded occupied but missing: %v", ErrShardStateUnusable, v.noun, file, err)
		}
		newState[slot] = st
		count += st.Count
	}
	for _, slot := range touched {
		// A slot the state records occupied must still hold its file: a touched
		// slot whose file is gone would fold from nothing and silently drop the
		// rows recorded behind it.
		if _, recorded := prev[slot]; recorded {
			file := shardFileName(v.bits, slot)
			if _, err := os.Stat(filepath.Join(v.shardDir, file)); err != nil {
				return nil, fmt.Errorf("%w: %s slot %s recorded occupied but missing: %v", ErrShardStateUnusable, v.noun, file, err)
			}
		}
		existing, err := loadSlotRowsFile[A](v, slot)
		if err != nil {
			return nil, err
		}
		folded := fold(existing, batches[slot])
		if len(folded) == 0 {
			// The slot emptied: nothing recorded, its file is pruned below.
			continue
		}
		file := shardFileName(v.bits, slot)
		path := filepath.Join(v.shardDir, file)
		data, sha, err := renderSlotFile(v, folded, fileKey)
		if err != nil {
			return nil, err
		}
		if st, ok := prev[slot]; ok && st.SHA256 == sha {
			if _, err := os.Stat(path); err == nil {
				newState[slot] = slotState{SHA256: sha, Count: len(folded)}
				count += len(folded)
				continue
			}
		}
		if err := writeFileAtomic(path, data, v.temp); err != nil {
			return nil, err
		}
		newState[slot] = slotState{SHA256: sha, Count: len(folded)}
		count += len(folded)
	}

	entries, err := os.ReadDir(v.shardDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		slot, ok := parseShardFileName(e.Name(), v.bits)
		if !ok {
			continue
		}
		if _, occupied := newState[slot]; occupied {
			continue
		}
		if err := os.Remove(filepath.Join(v.shardDir, e.Name())); err != nil {
			return nil, fmt.Errorf("prune stale %s shard %q: %w", v.noun, e.Name(), err)
		}
	}

	sd, err := json.Marshal(newState)
	if err != nil {
		return nil, fmt.Errorf("marshal %s shard state: %w", v.viewName, err)
	}
	if err := writeFileAtomic(v.state, sd, v.temp); err != nil {
		return nil, err
	}
	m := ShardManifest{
		Format:     v.format,
		Height:     height,
		TrieHeight: trieHeight,
		TipHash:    tipHash,
		Bits:       v.bits,
		Count:      count,
		Slots:      len(newState),
	}
	md, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal %s shards manifest: %w", v.viewName, err)
	}
	if err := writeFileAtomic(v.manifest, md, v.temp); err != nil {
		return nil, err
	}
	return &m, nil
}

// shardScheme owns the on-disk naming scheme every shard view follows. A view
// picks a key; the scheme spells the slot directory, the manifest beside it, the
// state file recording rewritten slots, and the temp glob for in-flight writes.
// No view repeats those spellings, so a new view cannot invent its own shape.
// The name directory uses the key "name" and has no placement domain, which is
// why each domain stays a per-view constant rather than living here.
type shardScheme struct {
	dirName      string
	manifestName string
	stateName    string
	tempPattern  string
}

func newShardScheme(view string) shardScheme {
	dir := view + "-shards"
	return shardScheme{
		dirName:      dir,
		manifestName: dir + "-manifest.json",
		stateName:    dir + "-state.json",
		tempPattern:  ".claimer-" + dir + "-*",
	}
}

// SlotSet is one sharded view's incremental buffers: rows accumulate per slot
// across Add calls and Write commits only the slots a call touched, through the
// shared primitives above. The view function, placement domain and width, slot
// key, sort order, and item equality arrive from each view file, so the fold and
// commit invariant lives here once while every view keeps its own rows,
// derivation, and identities beside it. Views whose fold is not this loop -- the
// token view merges by key against history and caps rows -- keep their own set
// instead of forcing a hook into it.
type SlotSet[T any] struct {
	viewFn func(dir string) shardView
	domain string // placement domain: hashed with the key into a slot
	bits   int    // slot count is 1<<bits; also pins the file-name width
	key    func(T) string
	less   func(a, b T) bool
	same   func(a, b T) bool // adjacent-run item equality; newest row wins
	slots  map[int][]T
	dirty  map[int]bool
}

// newSlotSet returns an empty set ready for Add.
func newSlotSet[T any](viewFn func(dir string) shardView, domain string, bits int,
	key func(T) string, less func(a, b T) bool, same func(a, b T) bool) *SlotSet[T] {
	return &SlotSet[T]{
		viewFn: viewFn,
		domain: domain,
		bits:   bits,
		key:    key,
		less:   less,
		same:   same,
		slots:  make(map[int][]T),
		dirty:  make(map[int]bool),
	}
}

// Add folds rows into the set: rows are grouped by slot, each group joins the
// slot's buffer through foldSlotRows -- sort under less with one row kept per
// adjacent run of equal items, the last row of the run winning, which is the
// newest declaration once the sort orders height last. Rows added across several
// calls end up in exactly the buffers one Add over their union would produce.
// An empty add touches nothing.
func (s *SlotSet[T]) Add(rows []T) {
	for slot, batch := range groupShards(rows, s.domain, s.bits, s.key) {
		s.slots[slot] = foldSlotRows(s.slots[slot], batch, s.less, s.same)
		s.dirty[slot] = true
	}
}

// foldSlotRows merges existing rows with batch under the view's comparator and
// equality, keeping one row per adjacent run of equal items -- the last of each
// run wins, the newest declaration once the sort orders height last. It is the
// single fold every writer path applies: the in-memory sets above, the full
// rewrite commit, and the incremental merge commit all land on these bytes, so
// their outputs match. When both sides are non-empty the result is a fresh
// slice; existing alone is sorted in place, which callers own.
func foldSlotRows[T any](existing, batch []T, less func(a, b T) bool, same func(a, b T) bool) []T {
	rows := existing
	if len(batch) > 0 {
		rows = make([]T, 0, len(existing)+len(batch))
		rows = append(rows, existing...)
		rows = append(rows, batch...)
	}
	if len(rows) < 2 {
		return rows
	}
	sort.SliceStable(rows, func(i, j int) bool { return less(rows[i], rows[j]) })
	w := 0
	for i := range rows {
		if i+1 < len(rows) && same(rows[i], rows[i+1]) {
			continue
		}
		rows[w] = rows[i]
		w++
	}
	return rows[:w]
}

// Write commits the set into dir bound to height, trieHeight, and tipHash
// through commitShards: one self-describing file per occupied slot, the state
// file recording every occupied slot's body sha256, and the slim manifest last.
// Only dirty slots are marshalled and digested; a clean slot whose file is on
// disk keeps it as-is, tampered files included -- an unchanged rewrite never
// repairs them. The dirty flags clear only once the commit succeeds.
func (s *SlotSet[T]) Write(dir string, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	m, err := commitShards(s.viewFn(dir), s.slots, s.dirty, height, trieHeight, tipHash, s.key)
	if err != nil {
		return nil, err
	}
	s.dirty = make(map[int]bool)
	return m, nil
}

// bound reports whether the view's manifest is bound to the given checkpoint
// state: height, trieHeight, and tipHash all match. It reads only the manifest --
// re-hashing slot files would read every shard on every start; lookups verify
// each slot against its own header when a reader fetches it instead. A missing
// or stale manifest is not bound; the caller rebuilds rather than fails. The
// daemon never reads shard rows back, so nothing decodes them here.
func (v shardView) bound(height, trieHeight int64, tipHash string) bool {
	return boundTriple(v.manifest, height, trieHeight, tipHash)
}

// boundTriple reports whether the manifest at path is bound to the given checkpoint
// state: height, trieHeight, and tipHash all match. It reads only the manifest --
// re-hashing view files would read every shard on every start; lookups verify each
// file against its own header when a reader fetches it instead. A missing or unreadable
// manifest is not bound; the caller rebuilds rather than fails. Every view's manifest
// carries these three fields under the same names, whichever other fields it records
// beside them.
func boundTriple(path string, height, trieHeight int64, tipHash string) bool {
	md, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var core struct {
		Height     int64  `json:"height"`
		TrieHeight int64  `json:"trie_height"`
		TipHash    string `json:"tip_hash"`
	}
	if err := json.Unmarshal(md, &core); err != nil {
		return false
	}
	return core.Height == height && core.TrieHeight == trieHeight && core.TipHash == tipHash
}

// lookupShards resolves one key through the view: it fetches the small manifest,
// checks the layout agrees with the writer's, reads the one slot file the key
// hashes to, verifies that file against its own header, and returns the rows
// match accepts. A slot file that is not on disk reads as no rows rather than an
// error; the daemon rebuilds an inconsistent view from verified coverage. An
// error means the shard state is missing, unreadable, or tampered with; a slot
// whose body does not hash to its header's sha256 is never trusted.
func lookupShards[T any](v shardView, key string, match func(T, string) bool) ([]T, error) {
	md, err := os.ReadFile(v.manifest)
	if err != nil {
		return nil, err
	}
	var m ShardManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return nil, fmt.Errorf("decode %s shards manifest: %w", v.viewName, err)
	}
	if m.Format != v.format || m.Bits != v.bits {
		return nil, fmt.Errorf("%s shards manifest format %q bits %d, want %q with %d bits", v.viewName, m.Format, m.Bits, v.format, v.bits)
	}
	slot := shardSlot(v.domain, key, m.Bits)
	file := shardFileName(m.Bits, slot)
	data, err := os.ReadFile(filepath.Join(v.shardDir, file))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	rows, err := readSlotRows[T](v, file, data)
	if err != nil {
		return nil, err
	}
	var found []T
	for _, row := range rows {
		if match(row, key) {
			found = append(found, row)
		}
	}
	return found, nil
}

// writeFileAtomic writes data through a temp file in the same directory and
// renames it into place, mirroring SaveCheckpoint's cleanup discipline.
func writeFileAtomic(path string, data []byte, tempPattern string) error {
	f, err := os.CreateTemp(filepath.Dir(path), tempPattern)
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		// Best-effort cleanup on the failure paths: the real errors are already
		// reported by the code below, so these discards only remove leftovers.
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	// Exported artifacts are world-readable, matching scan's and index's
	// writers; os.CreateTemp defaults to 0600.
	if err := f.Chmod(0o644); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// StagingDir is where a refold stages one view's artifacts beside the live ones.
// The fold writes there so readers keep resolving against the bound view until
// the swap lands; the daemon removes the root before staging and after the swap.
func StagingDir(dir, view string) string { return filepath.Join(dir, view+".refold-staging") }

// SwapRefold moves a staged refold into the live position and keeps the previous
// artifacts aside until every rename lands, so a failure restores what readers
// were using instead of leaving a manifest bound to slots that are not there.
// The slot directory moves first into its aside name, then the writer state, then
// the manifest last; only after all three land is the previous generation removed.
// A stale aside from an earlier interrupted swap is cleared before the move, so
// one crash cannot block every later refold. A staged fold with no occupied slots
// removes the live directory instead of staging one in.
func SwapRefold(view, stagedRoot, liveDir string) error {
	s := newShardScheme(view)
	stagedShard, liveShard := filepath.Join(stagedRoot, s.dirName), filepath.Join(liveDir, s.dirName)
	asideShard := liveShard + ".old"
	liveState, liveManifest := filepath.Join(liveDir, s.stateName), filepath.Join(liveDir, s.manifestName)
	stagedState, stagedManifest := filepath.Join(stagedRoot, s.stateName), filepath.Join(stagedRoot, s.manifestName)

	if _, err := os.Stat(stagedShard); err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("stat staged %s shards: %w", view, err)
		}
		if err := os.RemoveAll(liveShard); err != nil {
			return fmt.Errorf("remove live %s shards: %w", view, err)
		}
		for _, p := range []string{liveState, liveManifest} {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove %s: %w", filepath.Base(p), err)
			}
		}
		return nil
	}

	if err := os.RemoveAll(asideShard); err != nil {
		return fmt.Errorf("clear previous %s shards aside: %w", view, err)
	}
	if _, err := os.Stat(liveShard); err == nil {
		if err := os.Rename(liveShard, asideShard); err != nil {
			return fmt.Errorf("move aside %s shards: %w", view, err)
		}
	}

	// restore puts back what readers were using before this swap began.
	restore := func() error {
		_ = os.RemoveAll(liveShard) // best effort: the swap already failed
		if _, err := os.Stat(asideShard); err == nil {
			if rerr := os.Rename(asideShard, liveShard); rerr != nil {
				return fmt.Errorf("restore %s shards: %w", view, rerr)
			}
		}
		for _, old := range []string{liveState + ".old", liveManifest + ".old"} {
			if _, err := os.Stat(old); err == nil {
				_ = os.Rename(old, strings.TrimSuffix(old, ".old")) // best effort restore
			}
		}
		return nil
	}
	fail := func(err error) error {
		if rerr := restore(); rerr != nil {
			return fmt.Errorf("%w; restore failed: %v", err, rerr)
		}
		return err
	}

	if err := os.Rename(stagedShard, liveShard); err != nil {
		return fail(fmt.Errorf("stage in %s shards: %w", view, err))
	}
	for _, pair := range [][2]string{{stagedState, liveState}, {stagedManifest, liveManifest}} {
		if _, err := os.Stat(pair[0]); err != nil {
			continue
		}
		if _, err := os.Stat(pair[1]); err == nil {
			if err := os.Rename(pair[1], pair[1]+".old"); err != nil {
				return fail(fmt.Errorf("keep previous %s: %w", filepath.Base(pair[1]), err))
			}
		}
		if err := os.Rename(pair[0], pair[1]); err != nil {
			return fail(fmt.Errorf("stage in %s: %w", filepath.Base(pair[1]), err))
		}
	}

	_ = os.RemoveAll(asideShard)
	for _, p := range []string{liveState + ".old", liveManifest + ".old"} {
		_ = os.Remove(p)
	}
	return nil
}
