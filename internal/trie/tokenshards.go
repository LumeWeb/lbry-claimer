package trie

import (
	"cmp"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
)

var tokenShardNames = newShardScheme("token")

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

// TokenShardsDir and TokenShardsManifestPath are where the sharded token view
// lives inside a trie directory, beside the content shards. Slot files sit in
// their own subdirectory; neither the directory nor the manifest name parses as
// a range, so the range walk skips them with the rest of the trie state.
func TokenShardsDir(dir string) string { return filepath.Join(dir, tokenShardNames.dirName) }
func TokenShardsManifestPath(dir string) string {
	return filepath.Join(dir, tokenShardNames.manifestName)
}

// tokenShardView configures the shared shard primitives for the token view. Its
// identities are pinned by TestCommitmentIdentities; the state file beside the
// manifest records each occupied slot's body sha256 from the last commit, and
// only the daemon reads it.
func tokenShardView(dir string) shardView {
	return shardView{
		viewName: "token",
		noun:     "token",
		rowLabel: "token pointer",
		domain:   tokenShardDomain,
		bits:     tokenShardBits,
		format:   TokenShardsFormat,
		dir:      dir,
		shardDir: TokenShardsDir(dir),
		manifest: TokenShardsManifestPath(dir),
		state:    filepath.Join(dir, tokenShardNames.stateName),
		temp:     tokenShardNames.tempPattern,
	}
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
// left is pruned. The commit runs through the shared shard primitives in
// shardstore.go: the state file and the manifest are written after the slot
// files, each write atomic, so a crash never leaves a half-written shard set
// behind a bound manifest.
func WriteTokenShards(dir string, events []chain.Event, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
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
	for _, d := range declaringValues(events) {
		for _, tok := range tokenKeys(d.meta) {
			rows = append(rows, TokenPointer{Token: tok, Name: d.ev.Name, ClaimID: d.ev.ClaimID, Height: d.ev.Height})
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
// the slots its newly added rows touched. Add groups a range's rows by slot,
// sorts and folds each group once, then merges it into the slot buffer in a
// single pass -- no resort of history the range did not add to -- so a touched
// slot costs one linear pass over its accumulated rows and untouched slots are
// never read. Write marshals and digests only dirty slots and keeps clean ones
// byte-stable through the state file, so an unchanged rewrite commits identical
// bytes. The daemon holds one set for its run: startup seeds it from the verified
// coverage and each range adds only that range's rows at its durability boundary.
//
// The set keeps its own buffers on purpose: its fold merges by key against the
// slot's history and caps rows per token, which SlotSet's sort-and-dedup loop is
// not. Folding it into the shared set would add a hook only this view uses.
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

// Add folds rows into the set. Rows are grouped by slot, each group sorted and
// folded once, then merged into the slot's existing buffer in a single pass: a
// touched slot costs one linear pass over its accumulated rows plus its new rows,
// with no repeated resort of history the range did not add to. Cap eviction runs
// only when a slot crosses the cap. Untouched slots are never read. Rows added
// across several calls end up in exactly the buffers one Add over their union
// would produce -- a claim whose update lands in a later range than its original
// collapses to one pointer there too, at the newer height. An empty add touches
// nothing.
func (s *TokenShardSet) Add(rows []TokenPointer) {
	fresh := groupShards(rows, tokenShardDomain, tokenShardBits, func(p TokenPointer) string { return p.Token })
	for slot, batch := range fresh {
		sort.Slice(batch, func(i, j int) bool { return lessTokenPointer(batch[i], batch[j]) })
		batch = foldTokenRows(batch)
		merged := mergeTokenBuffers(s.slots[slot], batch)
		if len(merged) > tokenRowCap {
			merged = capTokenRows(merged)
		}
		s.slots[slot] = merged
		s.dirty[slot] = true
	}
}

// mergeTokenBuffers merges two canonically ordered, folded buffers into one
// canonical buffer. The branch compares rows by the fold key -- token, name, and
// claim id -- not by the full row: height is the canonical order's last tiebreak,
// so a same-key pair with different heights would otherwise look strictly ordered
// and both copies would be kept. Same-key pairs collapse to the newer height;
// equal heights are byte-identical rows, so either copy commits the same bytes.
// The result stays sorted and folded, which is the invariant that lets the next
// Add merge again without resorting history.
func mergeTokenBuffers(old, fresh []TokenPointer) []TokenPointer {
	merged := make([]TokenPointer, 0, len(old)+len(fresh))
	i, j := 0, 0
	for i < len(old) || j < len(fresh) {
		switch {
		case i >= len(old):
			merged = append(merged, fresh[j])
			j++
		case j >= len(fresh):
			merged = append(merged, old[i])
			i++
		case compareTokenKeys(old[i], fresh[j]) < 0:
			merged = append(merged, old[i])
			i++
		case compareTokenKeys(old[i], fresh[j]) > 0:
			merged = append(merged, fresh[j])
			j++
		default:
			if fresh[j].Height > old[i].Height {
				merged = append(merged, fresh[j])
			} else {
				merged = append(merged, old[i])
			}
			i++
			j++
		}
	}
	return merged
}

// compareTokenKeys orders two rows by token, name, and claim id -- the key that
// identifies one pointer per claim under one token -- ignoring height. Different
// keys order exactly as the canonical row order does; equal keys differ only in
// height, which is what the merge collapses on.
func compareTokenKeys(a, b TokenPointer) int {
	if c := cmp.Compare(a.Token, b.Token); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Name, b.Name); c != 0 {
		return c
	}
	return cmp.Compare(a.ClaimID, b.ClaimID)
}

// Write commits the set into dir bound to height, trieHeight, and tipHash
// through the shared shard primitives in shardstore.go: one self-describing file
// per occupied slot, the state file recording every occupied slot's body sha256,
// and the slim manifest last. Only dirty slots are marshalled and digested; a
// clean slot whose file is on disk keeps it as-is, tampered files included -- an
// unchanged rewrite never repairs them. The dirty flags clear only once the
// commit succeeds.
func (s *TokenShardSet) Write(dir string, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	m, err := commitShards(tokenShardView(dir), s.slots, s.dirty, height, trieHeight, tipHash, func(p TokenPointer) string {
		return p.Token
	})
	if err != nil {
		return nil, err
	}
	s.dirty = make(map[int]bool)
	return m, nil
}

// TokenShardsBound reports whether the sharded token view in dir is bound to the
// given checkpoint state.
func TokenShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	return tokenShardView(dir).bound(height, trieHeight, tipHash)
}

// MergeTokenShards folds one range's token pointer rows into the sharded token
// view in dir, bound to height, trieHeight, and tipHash. Only the slots the rows
// touch are read back (verified against their own headers), folded exactly as
// TokenShardSet.Add folds them -- sort under lessTokenPointer, collapse rows
// sharing token, name, and claim id to the newest height, merge into the slot's
// history by key, then enforce tokenRowCap -- and rewritten; untouched occupied
// slots keep their files and contribute their recorded counts to the manifest.
// An empty rows slice touches nothing and rebinds the manifest. A writer state
// that is missing over existing slot files, legacy-shaped, or corrupt fails with
// ErrShardStateUnusable: only WriteTokenShards over the full row set can vouch
// for those bytes.
func MergeTokenShards(dir string, rows []TokenPointer, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	key := func(p TokenPointer) string { return p.Token }
	fold := func(existing, batch []TokenPointer) []TokenPointer {
		if len(batch) == 0 {
			return existing
		}
		fresh := make([]TokenPointer, len(batch))
		copy(fresh, batch)
		sort.Slice(fresh, func(i, j int) bool { return lessTokenPointer(fresh[i], fresh[j]) })
		fresh = foldTokenRows(fresh)
		merged := mergeTokenBuffers(existing, fresh)
		if len(merged) > tokenRowCap {
			merged = capTokenRows(merged)
		}
		return merged
	}
	return mergeCommitShards(tokenShardView(dir), rows, fold, height, trieHeight, tipHash, key, key)
}

// LookupToken returns every pointer for a token from the sharded token view in
// dir: the slot's rows whose token matches, whichever claim carried it. The query
// is normalized the way tokenKeys stores keys -- lowercased and trimmed -- so a
// case- or padding-varied query resolves to the stored key instead of silently
// missing it. Resolution runs through the shared lookup in shardstore.go: the
// manifest, for format and bits, and the one slot file the token hashes to, which
// is verified against its own header line, so no index that grows with the slot
// count is ever downloaded. A token with no pointer -- its slot is empty, holds
// no matching row, or has no file on disk -- returns nil and no error: readers
// see no pointer rather than a stale one; the daemon rebuilds an inconsistent
// view from verified coverage. An error means the shard state is missing,
// unreadable, or tampered with.
func LookupToken(dir, token string) ([]TokenPointer, error) {
	key := strings.ToLower(strings.TrimSpace(token))
	return lookupShards[TokenPointer](tokenShardView(dir), key, func(p TokenPointer, k string) bool {
		return p.Token == k
	})
}

// ResetTokenShardsShards removes the manifest, writer state, and slot directory so a
// rebuild folds verified coverage from nothing.
func ResetTokenShards(dir string) error { return resetShardArtifacts(tokenShardView(dir)) }
