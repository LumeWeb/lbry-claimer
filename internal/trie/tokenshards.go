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
	"unicode"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
)

const (
	tokenShardsDirName      = "token-shards"
	tokenShardsManifestName = "token-shards-manifest.json"
	tokenShardsTempPattern  = ".claimer-token-shards-*"
)

// TokenShardsFormat is written into every token shards manifest. Like the range,
// index, winners, entities, winners shards, entity shards, and content shards
// formats, changing it silently invalidates every shard set already written;
// TestCommitmentIdentities pins it. The domain separator below decides which
// slot a token lands in, so it is pinned by the same test: changing either
// identity moves every pointer to a different slot.
const (
	TokenShardsFormat = "lbry-token-shards/1"
	tokenShardDomain  = "lbry-token/shards/1\n"
)

// tokenShardBits is the slot count of the sharded token view: 1<<tokenShardBits
// slots. Measured from a stratified sample of the chain -- 90,265 distinct
// tokens over 771 sampled blocks, Zipf-shaped frequencies -- with the per-token
// row cap in place and slot-granularity fetches, 65,536 slots put one query's
// download at p50 0.65 MB and worst case 5.4 MB: the class a phone tolerates on
// 4G. Fewer slots make individual slots too large to fetch per query; more slots
// buy nothing a lookup needs.
const tokenShardBits = 16

// tokenRowCap bounds one token's rows in the view: the newest tokenRowCap
// entries survive and older ones are evicted as newer claims join the token. The
// cap is what keeps a per-query fetch bounded -- without it a common word like
// "the" indexes every claim that ever used it (measured sample: p99 fetch
// 642 MB uncapped); with it the worst single-token fetch stays in the few-MB
// class and ten thousand results remain ample for a discovery surface.
const tokenRowCap = 10000

// TokenPointer is one alias entry of the token view: an indexed word or tag and
// the claim that carries it. It never carries the record itself -- readers
// follow the pointer to the entity view under the name, which holds the
// canonical record store. Height is the event's block height: the per-token cap
// evicts the oldest entries by it, and readers can order results by recency.
type TokenPointer struct {
	Token   string `json:"token"`
	Name    string `json:"name"`
	ClaimID string `json:"claim_id"`
	Height  int64  `json:"height"`
}

// TokenShard locates one slot file inside the token shards directory. File is
// the base name within TokenShardsDir; Count and SHA256 describe its contents so
// a reader verifies a slot before trusting any row from it.
type TokenShard struct {
	Slot   int    `json:"slot"`
	File   string `json:"file"`
	Count  int    `json:"count"`
	SHA256 string `json:"sha256"`
}

// TokenShardsManifest binds the shard set to the checkpoint it was derived from,
// so a restart can tell whether the shards match the trie state on disk. Bits
// records the slot count actually used, which makes the layout self-describing:
// LookupToken resolves a token with the manifest's bits rather than a hardcoded
// count. Count is the number of pointer rows.
type TokenShardsManifest struct {
	Format     string       `json:"format"`
	Height     int64        `json:"height"`
	TrieHeight int64        `json:"trie_height"`
	TipHash    string       `json:"tip_hash"`
	Bits       int          `json:"bits"`
	Count      int          `json:"count"`
	Slots      []TokenShard `json:"slots"`
}

// TokenShardsDir and TokenShardsManifestPath are where the sharded token view
// lives inside a trie directory, beside the content shards. Slot files sit in
// their own subdirectory; neither the directory nor the manifest name parses as
// a range, so the range walk skips them with the rest of the trie state.
func TokenShardsDir(dir string) string { return filepath.Join(dir, tokenShardsDirName) }
func TokenShardsManifestPath(dir string) string {
	return filepath.Join(dir, tokenShardsManifestName)
}

// tokenSlot maps a token to one of 1<<bits slots by hashing the pinned domain
// together with the token string. The mask is an untyped constant so bits=16
// fills all sixteen bits of the word read from the digest. Placement keys on the
// token alone, and its domain differs from every other view's, so the views
// place their keys independently.
func tokenSlot(token string, bits int) int {
	h := sha256.Sum256([]byte(tokenShardDomain + token))
	return int(binary.BigEndian.Uint16(h[:]) & uint16(1<<uint(bits)-1))
}

// WriteTokenShards writes the token view as one file per occupied slot plus its
// manifest into dir, binding them to height, trieHeight, and tipHash. It is the
// cold-path entry point: derive the rows from events in one pass, then commit
// through a fresh set. The daemon holds a TokenShardSet across its run instead,
// adding each range's rows so a checkpoint commits only the slots those rows
// touch. Only claim_name and update_claim events carry indexed words; supports
// and spends contribute nothing. A value that decodes malformed is skipped --
// the same honesty gap the event log keeps for unparseable claim scripts: one
// odd historical value must not wedge the daemon. Rows are folded by token,
// name, and claim id keeping the newest height, then capped per token, and
// sorted, so a rewrite of unchanged coverage commits identical bytes. An
// unchanged slot keeps the file already on disk instead; a slot whose last row
// left is pruned. The manifest is written last so it commits to every slot's
// sha256; each write is atomic, so a crash never leaves a half-written shard set
// behind a bound manifest.
func WriteTokenShards(dir string, events []chain.Event, height, trieHeight int64, tipHash string) (*TokenShardsManifest, error) {
	s := NewTokenShardSet()
	s.Add(TokenRowsFrom(events))
	return s.Write(dir, height, trieHeight, tipHash)
}

// TokenRowsFrom decodes each declaring event's value into pointer rows: one row
// per indexed word -- title tokens and whole tags -- at the event's height. Rows
// are sorted by token, name, claim id, and height, then folded: a claim updating
// with unchanged wording collapses to its newest row instead of duplicating it
// (measured over a stratified sample, 86.5% of consecutive wordings are
// unchanged repeats, so folding is what keeps token rows at claim scale rather
// than event scale). A token a claim carries both as a tag and as a title word
// collapses here too. Supports, spends, empty values, and malformed values carry
// no rows.
func TokenRowsFrom(events []chain.Event) []TokenPointer {
	var rows []TokenPointer
	for _, ev := range events {
		if (ev.Op != opClaimName && ev.Op != opUpdateClaim) || len(ev.Value) == 0 {
			continue
		}
		m, status := claim.Decode(ev.Value)
		if status != claim.MetaOK || m == nil {
			// Malformed or carrying nothing readable: skipped, not fatal.
			continue
		}
		for _, tok := range tokenKeys(m) {
			rows = append(rows, TokenPointer{Token: tok, Name: ev.Name, ClaimID: ev.ClaimID, Height: ev.Height})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return lessTokenPointer(rows[i], rows[j]) })
	return foldTokenRows(rows)
}

// tokenKeys extracts the index keys one decoded value carries. Every tag is
// indexed as a whole lowercased trimmed string -- punctuation and inner spaces
// included -- so an exact tag query matches what the claim wrote. The title is
// lowercased and split into maximal runs of letters and digits: whitespace,
// punctuation, and symbols separate words. No stemming. A key already taken by
// an earlier tag is not repeated, so a word that is both a tag and a title word
// indexes once per claim. A value with neither tags nor title words yields no
// keys.
func tokenKeys(m *claim.ValueMeta) []string {
	var keys []string
	seen := make(map[string]struct{})
	add := func(k string) {
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	for _, tag := range m.Tags {
		if k := strings.ToLower(strings.TrimSpace(tag)); k != "" {
			add(k)
		}
	}
	var cur []rune
	flush := func() {
		if len(cur) == 0 {
			return
		}
		add(string(cur))
		cur = cur[:0]
	}
	for _, r := range strings.ToLower(m.Title) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur = append(cur, r)
		} else {
			flush()
		}
	}
	flush()
	return keys
}

// lessTokenPointer is the token view's row order: token, then name, claim id,
// height. Height sorts last so rows sharing token, name, and claim id sit
// adjacent in ascending height -- foldTokenRows keeps the newest of each group,
// and capTokenRows selects an over-cap block's newest rows by height.
// TokenRowsFrom and TokenShardSet.Add both use it, so buffers built
// across several Adds land in exactly the order one derivation over their union
// would.
func lessTokenPointer(a, b TokenPointer) bool {
	if a.Token != b.Token {
		return a.Token < b.Token
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if a.ClaimID != b.ClaimID {
		return a.ClaimID < b.ClaimID
	}
	return a.Height < b.Height
}

// foldTokenRows collapses rows sharing token, name, and claim id, keeping the
// one with the greatest height: rows arrive sorted, so the last of each group
// wins. It runs in place and assumes sorted input; an empty slice folds to
// itself. An update re-declaring its claim's wording must not duplicate a
// pointer -- see TokenRowsFrom for the measured repeat rate that makes this
// load-bearing.
func foldTokenRows(rows []TokenPointer) []TokenPointer {
	if len(rows) == 0 {
		return rows
	}
	w := 0
	for i := 1; i < len(rows); i++ {
		if rows[i].Token == rows[w].Token && rows[i].Name == rows[w].Name && rows[i].ClaimID == rows[w].ClaimID {
			rows[w] = rows[i] // sorted by height ascending within the group: newest wins
			continue
		}
		w++
		rows[w] = rows[i]
	}
	return rows[:w+1]
}

// capTokenRows enforces tokenRowCap per token: a token block longer than the cap
// keeps its tokenRowCap newest entries by height and drops the older ones. The
// canonical row order is token, name, claim id, height, so a block is not
// height-ordered; an over-cap block is selected on a copy ordered by height
// descending with the canonical order breaking ties, and the kept rows go back
// into canonical order. Eviction is deterministic given the same rows, so an
// unchanged rewrite commits identical bytes. A claim whose wording changed leaves
// its old tokens behind until newer claims push them past the cap: measured over
// the stratified sample only 13.5% of consecutive wordings change, and the cap
// bounds how long a stale entry can outlive its claim; supersession machinery is
// deferred until a consumer demands it.
func capTokenRows(rows []TokenPointer) []TokenPointer {
	w := 0
	for i := 0; i < len(rows); {
		j := i
		for j < len(rows) && rows[j].Token == rows[i].Token {
			j++
		}
		if j-i <= tokenRowCap {
			for k := i; k < j; k++ {
				rows[w] = rows[k]
				w++
			}
			i = j
			continue
		}
		block := make([]TokenPointer, j-i)
		copy(block, rows[i:j])
		sort.Slice(block, func(a, b int) bool {
			if block[a].Height != block[b].Height {
				return block[a].Height > block[b].Height
			}
			return lessTokenPointer(block[a], block[b])
		})
		kept := block[:tokenRowCap]
		sort.Slice(kept, func(a, b int) bool { return lessTokenPointer(kept[a], kept[b]) })
		for k := range kept {
			rows[w] = kept[k]
			w++
		}
		i = j
	}
	return rows[:w]
}

// TokenShardSet accumulates pointer rows per slot so each checkpoint commits only
// the slots its newly added rows touched. Add hashes every row once into its
// slot buffer and keeps the buffer sorted, folded, and capped; Write marshals and
// digests only the dirty slots and reuses the previous manifest's entries for the
// clean ones, so a full-chain scan does work linear in each range's new rows
// instead of quadratic in the accumulated coverage. The daemon holds one set for
// its run: startup seeds it from the verified coverage and each range adds only
// that range's rows at its durability boundary.
type TokenShardSet struct {
	slots map[int][]TokenPointer
	dirty map[int]bool
}

// NewTokenShardSet returns an empty set ready for Add.
func NewTokenShardSet() *TokenShardSet {
	return &TokenShardSet{
		slots: make(map[int][]TokenPointer),
		dirty: make(map[int]bool),
	}
}

// Add folds rows into the set: each row is hashed once into its slot buffer, and
// every touched slot is re-sorted, folded by token/name/claim id keeping the
// newest height, and capped per token. Rows added across several calls end up in
// exactly the buffers one Add over their union would produce -- a claim whose
// update lands in a later range than its original collapses to one pointer there
// too, at the newer height. An empty add touches nothing.
func (s *TokenShardSet) Add(rows []TokenPointer) {
	touched := make(map[int]struct{}, len(rows))
	for _, row := range rows {
		slot := tokenSlot(row.Token, tokenShardBits)
		s.slots[slot] = append(s.slots[slot], row)
		touched[slot] = struct{}{}
	}
	for slot := range touched {
		buf := s.slots[slot]
		sort.Slice(buf, func(i, j int) bool { return lessTokenPointer(buf[i], buf[j]) })
		buf = foldTokenRows(buf)
		buf = capTokenRows(buf)
		s.slots[slot] = buf
		s.dirty[slot] = true
	}
}

// Write commits the set into dir bound to height, trieHeight, and tipHash: one
// file per occupied slot plus the manifest, written last so it commits to every
// slot's sha256. Only dirty slots are marshalled and digested; a clean slot whose
// file is on disk keeps the entry the previous manifest already recorded. A slot
// whose recomputed bytes match that entry also keeps its file, so an unchanged
// rewrite commits identical bytes; a missing file is rewritten even when its
// recorded sha256 still matches. An externally tampered slot is never repaired by
// an unchanged rewrite -- it fails loudly at lookup until its content changes or
// the view rebuilds, the same contract the other shard views keep. A slot whose
// last row left is pruned; only files matching this writer's own naming are
// removed. Every write is atomic, so a crash never leaves a half-written shard set
// behind a bound manifest, and the dirty flags clear only once the manifest
// commits.
func (s *TokenShardSet) Write(dir string, height, trieHeight int64, tipHash string) (*TokenShardsManifest, error) {
	slots := make([]int, 0, len(s.slots))
	for slot := range s.slots {
		slots = append(slots, slot)
	}
	sort.Ints(slots)

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(TokenShardsDir(dir), 0o755); err != nil {
		return nil, err
	}

	count := 0
	for _, rows := range s.slots {
		count += len(rows)
	}
	m := TokenShardsManifest{
		Format:     TokenShardsFormat,
		Height:     height,
		TrieHeight: trieHeight,
		TipHash:    tipHash,
		Bits:       tokenShardBits,
		Count:      count,
	}
	// The previous manifest lets a clean slot keep the file already on disk and
	// its recorded entry instead of committing identical bytes again.
	prev := loadPrevTokenShards(dir)

	m.Slots = make([]TokenShard, 0, len(slots))
	for _, slot := range slots {
		rows := s.slots[slot]
		file := tokenShardFileName(slot)
		path := filepath.Join(TokenShardsDir(dir), file)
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
				return nil, fmt.Errorf("marshal token pointer %q: %w", row.Token, err)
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
				m.Slots = append(m.Slots, TokenShard{Slot: slot, File: file, Count: len(rows), SHA256: sha})
				continue
			}
		}
		if err := writeFileAtomic(path, data, tokenShardsTempPattern); err != nil {
			return nil, err
		}
		m.Slots = append(m.Slots, TokenShard{Slot: slot, File: file, Count: len(rows), SHA256: sha})
	}

	// A slot whose last pointer row left must not keep a file. Prune every slot
	// file absent from the new occupied set so the directory holds exactly one
	// file per occupied slot after this write. Only files matching this writer's
	// own naming are removed; temporary files and anything else are left alone.
	keep := make(map[int]bool, len(slots))
	for _, slot := range slots {
		keep[slot] = true
	}
	entries, err := os.ReadDir(TokenShardsDir(dir))
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		slot, ok := parseTokenShardName(e.Name())
		if !ok || keep[slot] {
			continue
		}
		if err := os.Remove(filepath.Join(TokenShardsDir(dir), e.Name())); err != nil {
			return nil, fmt.Errorf("prune stale token shard %q: %w", e.Name(), err)
		}
	}

	md, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal token shards manifest: %w", err)
	}
	if err := writeFileAtomic(TokenShardsManifestPath(dir), md, tokenShardsTempPattern); err != nil {
		return nil, err
	}
	s.dirty = make(map[int]bool)
	return &m, nil
}

// tokenShardFileName names one slot file. The token view's slot count needs five
// digits, the same width as the entity and content views; each view owns its own
// file shape and directory.
func tokenShardFileName(slot int) string { return fmt.Sprintf("%05d.jsonl", slot) }

// parseTokenShardName reports whether name is this writer's slot file for slot.
// It accepts exactly the five-digit .jsonl shape tokenShardFileName produces, so
// temporary files and anything else in the directory are never matched.
func parseTokenShardName(name string) (int, bool) {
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
	if err != nil || slot < 0 || slot >= 1<<tokenShardBits {
		return 0, false
	}
	return slot, true
}

// loadPrevTokenShards reads the manifest already in dir and returns its slots
// keyed by slot number, or nil when there is nothing usable to compare against:
// a missing or unreadable manifest, or one written with a different slot count,
// whose slot numbers would not line up with this layout.
func loadPrevTokenShards(dir string) map[int]TokenShard {
	md, err := os.ReadFile(TokenShardsManifestPath(dir))
	if err != nil {
		return nil
	}
	var m TokenShardsManifest
	if err := json.Unmarshal(md, &m); err != nil || m.Bits != tokenShardBits {
		return nil
	}
	out := make(map[int]TokenShard, len(m.Slots))
	for _, s := range m.Slots {
		out[s.Slot] = s
	}
	return out
}

// TokenShardsBound reports whether the sharded token view in dir is bound to the
// given checkpoint state: its manifest matches height, trieHeight, and tipHash.
// Like the other shard bounds it does not re-hash slot files -- that would read
// every shard on every start; LookupToken verifies each slot's sha256 when a
// reader fetches it instead. A missing or stale manifest is not bound; the daemon
// rebuilds rather than fails. The daemon never reads shard rows back, so nothing
// decodes them here.
func TokenShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	md, err := os.ReadFile(TokenShardsManifestPath(dir))
	if err != nil {
		return false
	}
	var m TokenShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return false
	}
	return m.Height == height && m.TrieHeight == trieHeight && m.TipHash == tipHash
}

// LookupToken returns every pointer for a token from the sharded token view in
// dir: the slot's rows whose token matches, whichever claim carried it. A token
// with no pointer -- its slot is empty or holds no matching row -- returns nil and
// no error: readers see no pointer rather than a stale one. An error means the
// shard state is missing, unreadable, or tampered with; a slot file whose bytes do
// not hash to the manifest's sha256 is never trusted.
func LookupToken(dir, token string) ([]TokenPointer, error) {
	md, err := os.ReadFile(TokenShardsManifestPath(dir))
	if err != nil {
		return nil, err
	}
	var m TokenShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return nil, fmt.Errorf("decode token shards manifest: %w", err)
	}
	if m.Format != TokenShardsFormat || m.Bits != tokenShardBits {
		return nil, fmt.Errorf("token shards manifest format %q bits %d, want %q with %d bits", m.Format, m.Bits, TokenShardsFormat, tokenShardBits)
	}
	slot := tokenSlot(token, m.Bits)
	var entry *TokenShard
	for i := range m.Slots {
		if m.Slots[i].Slot == slot {
			entry = &m.Slots[i]
			break
		}
	}
	if entry == nil {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Join(TokenShardsDir(dir), entry.File))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
		return nil, fmt.Errorf("token shard %s hashes to %s, manifest says %s", entry.File, got, entry.SHA256)
	}
	var found []TokenPointer
	count := 0
	dec := json.NewDecoder(bytes.NewReader(data))
	for dec.More() {
		var p TokenPointer
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("decode token pointer row: %w", err)
		}
		count++
		if p.Token == token {
			found = append(found, p)
		}
	}
	if count != entry.Count {
		return nil, fmt.Errorf("token shard %s holds %d rows, manifest says %d", entry.File, count, entry.Count)
	}
	return found, nil
}
