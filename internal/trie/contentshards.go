package trie

import (
	"path/filepath"
	"sort"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
)

const (
	contentShardsDirName      = "content-shards"
	contentShardsManifestName = "content-shards-manifest.json"
	contentShardsStateName    = "content-shards-state.json"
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

// ContentShardsDir and ContentShardsManifestPath are where the sharded content
// view lives inside a trie directory, beside the entity shards. Slot files sit
// in their own subdirectory; neither the directory nor the manifest name parses
// as a range, so the range walk skips them with the rest of the trie state.
func ContentShardsDir(dir string) string { return filepath.Join(dir, contentShardsDirName) }
func ContentShardsManifestPath(dir string) string {
	return filepath.Join(dir, contentShardsManifestName)
}

// contentShardView configures the shared shard primitives for the content view.
// Its identities are pinned by TestCommitmentIdentities; the state file beside
// the manifest records each occupied slot's body sha256 from the last commit,
// and only the daemon reads it.
func contentShardView(dir string) shardView {
	return shardView{
		viewName: "content",
		noun:     "content",
		rowLabel: "content pointer",
		domain:   contentShardDomain,
		bits:     contentShardBits,
		format:   ContentShardsFormat,
		dir:      dir,
		shardDir: ContentShardsDir(dir),
		manifest: ContentShardsManifestPath(dir),
		state:    filepath.Join(dir, contentShardsStateName),
		temp:     contentShardsTempPattern,
	}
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
// already on disk instead; a slot whose last row left is pruned. The commit runs
// through the shared shard primitives in shardstore.go: the state file and the
// manifest are written after the slot files, each write atomic, so a crash never
// leaves a half-written shard set behind a bound manifest.
func WriteContentShards(dir string, events []chain.Event, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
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
// and digests only the dirty slots and keeps the files the state file records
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
		slot := shardSlot(contentShardDomain, row.Hash, contentShardBits)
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

// Write commits the set into dir bound to height, trieHeight, and tipHash
// through the shared shard primitives in shardstore.go: one self-describing file
// per occupied slot, the state file recording every occupied slot's body sha256,
// and the slim manifest last. Only dirty slots are marshalled and digested; a
// clean slot whose file is on disk keeps it as-is, tampered files included -- an
// unchanged rewrite never repairs them. The dirty flags clear only once the
// commit succeeds.
func (s *ContentShardSet) Write(dir string, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	m, err := commitShards(contentShardView(dir), s.slots, s.dirty, height, trieHeight, tipHash, func(p ContentPointer) string {
		return p.Hash
	})
	if err != nil {
		return nil, err
	}
	s.dirty = make(map[int]bool)
	return m, nil
}

// ContentShardsBound reports whether the sharded content view in dir is bound to
// the given checkpoint state: its manifest matches height, trieHeight, and
// tipHash. Like the other shard bounds it reads only the manifest -- re-hashing
// slot files would read every shard on every start; LookupContent verifies each
// slot against its own header when a reader fetches it instead. A missing or
// stale manifest is not bound; the daemon rebuilds rather than fails. The daemon
// never reads shard rows back, so nothing decodes them here.
func ContentShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	return contentShardView(dir).bound(height, trieHeight, tipHash)
}

// LookupContent returns every pointer for a content hash from the sharded
// content view in dir: the slot's rows whose hash matches, whichever kind or
// claim declared them. Resolution runs through the shared lookup in shardstore.go:
// the manifest, for format and bits, and the one slot file the hash places it
// in, which is verified against its own header line, so no index that grows with
// the slot count is ever downloaded. A hash with no pointer -- its slot is empty,
// holds no matching row, or has no file on disk -- returns nil and no error:
// readers see no pointer rather than a stale one; the daemon rebuilds an
// inconsistent view from verified coverage. An error means the shard state is
// missing, unreadable, or tampered with.
func LookupContent(dir, hash string) ([]ContentPointer, error) {
	return lookupShards[ContentPointer](contentShardView(dir), hash, func(p ContentPointer, k string) bool {
		return p.Hash == k
	})
}
