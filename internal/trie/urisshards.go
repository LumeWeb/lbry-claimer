package trie

import (
	"path/filepath"
	"sort"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
)

const (
	uriShardsDirName      = "uri-shards"
	uriShardsManifestName = "uri-shards-manifest.json"
	uriShardsStateName    = "uri-shards-state.json"
	uriShardsTempPattern  = ".claimer-uri-shards-*"
)

// UriShardsFormat is written into every uri shards manifest. Like the range,
// index, winners, entities, winners shards, entity shards, content shards,
// token shards, channel shards, and name directory formats, changing it silently
// invalidates every shard set already written; TestCommitmentIdentities pins
// it. The domain separator below decides which slot a uri lands in, so it is
// pinned by the same test: changing either identity moves every pointer to a
// different slot.
const (
	UriShardsFormat = "lbry-uri-shards/1"
	uriShardDomain  = "lbry-uri/shards/1\n"
)

// uriShardBits is the slot count of the sharded uri view: 1<<uriShardBits
// slots. Inference, not measurement: no chain value carries a source url in
// every era sampled so far, so cardinality is unknown. Fourteen bits matches
// the content class -- pointer rows are small and sparse, keeping one slot in
// the few-kilobyte class a reader fetches whole even at name-scale
// cardinality. Revisit with measurement once real uris appear.
const uriShardBits = 14

// UriPointer is one pointer row of the uri view: an opaque source url and the
// claim that carries it. It never carries the record itself -- readers follow
// the pointer to the entity view under the name, which holds the canonical
// record store. The url is stored exactly as decoded: no scheme parsing, no
// case folding, no normalization. Two textual forms of the same locator are
// two rows; a reader that needs a variant re-encodes and tries it.
type UriPointer struct {
	URI     string `json:"uri"`
	Name    string `json:"name"`
	ClaimID string `json:"claim_id"`
}

// UriShardsDir and UriShardsManifestPath are where the sharded uri view lives
// inside a trie directory, beside the content shards. Slot files sit in their
// own subdirectory; neither the directory nor the manifest name parses as a
// range, so the range walk skips them with the rest of the trie state.
func UriShardsDir(dir string) string { return filepath.Join(dir, uriShardsDirName) }
func UriShardsManifestPath(dir string) string {
	return filepath.Join(dir, uriShardsManifestName)
}

// uriShardView configures the shared shard primitives for the uri view. Its
// identities are pinned by TestCommitmentIdentities; the state file beside the
// manifest records each occupied slot's body sha256 from the last commit, and
// only the daemon reads it.
func uriShardView(dir string) shardView {
	return shardView{
		viewName: "uri",
		noun:     "uri",
		rowLabel: "uri pointer",
		domain:   uriShardDomain,
		bits:     uriShardBits,
		format:   UriShardsFormat,
		dir:      dir,
		shardDir: UriShardsDir(dir),
		manifest: UriShardsManifestPath(dir),
		state:    filepath.Join(dir, uriShardsStateName),
		temp:     uriShardsTempPattern,
	}
}

// WriteURIShards writes the uri view as one file per occupied slot plus its
// manifest into dir, binding them to height, trieHeight, and tipHash. It is the
// cold-path entry point: derive the rows from events in one pass, then commit
// through a fresh set. The daemon holds a UriShardSet across its run instead,
// adding each range's rows so a checkpoint commits only the slots those rows
// touch. Only claim_name and update_claim events carry a source url; supports
// and spends carry none. A value that decodes malformed is skipped -- the same
// honesty gap the event log keeps for unparseable claim scripts: one odd
// historical value must not wedge the daemon. Rows are deduplicated and sorted
// by uri, name, and claim id, so a rewrite of unchanged coverage commits
// identical bytes. An unchanged slot keeps the file already on disk instead; a
// slot whose last row left is pruned. The commit runs through the shared shard
// primitives in shardstore.go: the state file and the manifest are written
// after the slot files, each write atomic, so a crash never leaves a
// half-written shard set behind a bound manifest.
func WriteURIShards(dir string, events []chain.Event, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	s := NewUriShardSet()
	s.Add(URIRowsFrom(events))
	return s.Write(dir, height, trieHeight, tipHash)
}

// URIRowsFrom decodes each declaring event's value into pointer rows: one row
// per claim whose v2 source carries a url. Identical rows collapse -- a claim's
// update repeating its original url must not double a pointer. The result is
// sorted by uri, name, and claim id with duplicates adjacent, the shape
// UriShardSet.Add folds further rows into.
func URIRowsFrom(events []chain.Event) []UriPointer {
	var rows []UriPointer
	for _, ev := range events {
		if (ev.Op != opClaimName && ev.Op != opUpdateClaim) || len(ev.Value) == 0 {
			continue
		}
		m, status := claim.Decode(ev.Value)
		if status != claim.MetaOK || m == nil {
			// Malformed or carrying nothing readable: skipped, not fatal.
			continue
		}
		if m.URI == "" {
			continue
		}
		rows = append(rows, UriPointer{URI: m.URI, Name: ev.Name, ClaimID: ev.ClaimID})
	}
	sort.Slice(rows, func(i, j int) bool { return lessUriPointer(rows[i], rows[j]) })
	deduped := make([]UriPointer, 0, len(rows))
	for i, r := range rows {
		if i > 0 && r == rows[i-1] {
			continue
		}
		deduped = append(deduped, r)
	}
	return deduped
}

// lessUriPointer is the uri view's row order: uri, then name, claim id. The
// order compares whole strings with no folding, matching how rows are stored
// and matched. URIRowsFrom and UriShardSet.Add both use it, so buffers built
// across several Adds land in exactly the order one derivation over their union
// would.
func lessUriPointer(a, b UriPointer) bool {
	if a.URI != b.URI {
		return a.URI < b.URI
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.ClaimID < b.ClaimID
}

// UriShardSet accumulates pointer rows per slot so each checkpoint commits only
// the slots its newly added rows touched. Add hashes every row once into its
// slot buffer and keeps the buffer sorted and deduplicated; Write marshals and
// digests only the dirty slots and keeps the files the state file records for
// the clean ones, so a full-chain scan does work linear in each range's new
// rows instead of quadratic in the accumulated coverage. The daemon holds one
// set for its run: startup seeds it from the verified coverage and each range
// adds only that range's rows at its durability boundary.
type UriShardSet struct {
	slots map[int][]UriPointer
	dirty map[int]bool
}

// NewUriShardSet returns an empty set ready for Add.
func NewUriShardSet() *UriShardSet {
	return &UriShardSet{
		slots: make(map[int][]UriPointer),
		dirty: make(map[int]bool),
	}
}

// Add folds rows into the set: rows are grouped by slot, each group folds into
// the slot's buffer, and every touched slot is re-sorted and deduplicated in
// lessUriPointer order. Rows added across several calls end up in exactly the
// buffers one Add over their union would produce -- a claim whose update lands
// in a later range than its original collapses to one pointer there too. An
// empty add touches nothing.
func (s *UriShardSet) Add(rows []UriPointer) {
	for slot, batch := range groupShards(rows, uriShardDomain, uriShardBits, func(p UriPointer) string { return p.URI }) {
		buf := append(s.slots[slot], batch...)
		sort.Slice(buf, func(i, j int) bool { return lessUriPointer(buf[i], buf[j]) })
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
// through the shared shard primitives in shardstore.go: one self-describing
// file per occupied slot, the state file recording every occupied slot's body
// sha256, and the slim manifest last. Only dirty slots are marshalled and
// digested; a clean slot whose file is on disk keeps it as-is, tampered files
// included -- an unchanged rewrite never repairs them. The dirty flags clear
// only once the commit succeeds.
func (s *UriShardSet) Write(dir string, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	m, err := commitShards(uriShardView(dir), s.slots, s.dirty, height, trieHeight, tipHash, func(p UriPointer) string {
		return p.URI
	})
	if err != nil {
		return nil, err
	}
	s.dirty = make(map[int]bool)
	return m, nil
}

// UriShardsBound reports whether the sharded uri view in dir is bound to the
// given checkpoint state: its manifest matches height, trieHeight, and tipHash.
// Like the other shard bounds it reads only the manifest -- re-hashing slot
// files would read every shard on every start; LookupURI verifies each slot
// against its own header when a reader fetches it instead. A missing or stale
// manifest is not bound; the daemon rebuilds rather than fails. The daemon never
// reads shard rows back, so nothing decodes them here.
func UriShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	return uriShardView(dir).bound(height, trieHeight, tipHash)
}

// LookupURI returns every pointer for a source url from the sharded uri view in
// dir: the slot's rows whose uri matches exactly. Resolution runs through the
// shared lookup in shardstore.go: the manifest, for format and bits, and the
// one slot file the url places it in, which is verified against its own header
// line, so no index that grows with the slot count is ever downloaded. The
// match compares whole strings with no folding: a uri that differs only in case
// or encoding is a different key and returns nothing here; a reader holding a
// variant re-encodes and tries that form. A url with no pointer -- its slot is
// empty, holds no matching row, or has no file on disk -- returns nil and no
// error: readers see no pointer rather than a stale one; the daemon rebuilds an
// inconsistent view from verified coverage. An error means the shard state is
// missing, unreadable, or tampered with.
func LookupURI(dir, uri string) ([]UriPointer, error) {
	return lookupShards[UriPointer](uriShardView(dir), uri, func(p UriPointer, k string) bool {
		return p.URI == k
	})
}
