package trie

import (
	"bytes"
	"encoding/hex"
	"path/filepath"
	"sort"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
)

var channelShardNames = newShardScheme("channel")

// ChannelShardsFormat is written into every channel shards manifest. Like the
// range, index, winners, entities, winners shards, entity shards, content
// shards, and token shards formats, changing it silently invalidates every
// shard set already written; TestCommitmentIdentities pins it. The domain
// separator below decides which slot a channel claim ID lands in, so it is
// pinned by the same test: changing either identity moves every pointer to a
// different slot.
const (
	ChannelShardsFormat = "lbry-channel-shards/1"
	channelShardDomain  = "lbry-channel/shards/1\n"
)

// channelShardBits is the slot count of the sharded channel view:
// 1<<channelShardBits slots. Inference from a stratified tip-window sample
// (heights 2,249,024-2,249,323): 5,855 of 6,965 modern values are
// channel-signed, across 962 distinct signing channels, one channel signing
// 852 items -- a power law over persistent entities. Channels persist, so the
// chain-wide distinct-channel count saturates far below the item count; at
// 16,384 slots -- the entity and content precedent for high-cardinality keys
// -- an occupied slot stays in the hundred-kilobyte class a reader fetches
// whole at the inferred chain scale. Revisit with measurement once a full sync
// lands.
const channelShardBits = 14

// ChannelPointer is one item entry of the channel view: a claim linked to a
// channel by its signature envelope, with the height its signing value
// arrived. Channel is the display-order hex claim ID of the signing channel --
// the key a reader resolves from the winners view for an @name. The linkage
// is what the envelope claims; recording it does not verify the signature
// against the channel's public key. Readers list a channel's items from one
// slot; Height lets them order by arrival.
type ChannelPointer struct {
	Channel string `json:"channel"`
	ClaimID string `json:"claim_id"`
	Name    string `json:"name"`
	Height  int64  `json:"height"`
}

// ChannelShardsDir and ChannelShardsManifestPath are where the sharded channel
// view lives inside a trie directory, beside the token shards. Slot files sit
// in their own subdirectory; neither the directory nor the manifest name parses
// as a range, so the range walk skips them with the rest of the trie state.
func ChannelShardsDir(dir string) string { return filepath.Join(dir, channelShardNames.dirName) }
func ChannelShardsManifestPath(dir string) string {
	return filepath.Join(dir, channelShardNames.manifestName)
}

// channelShardView configures the shared shard primitives for the channel view.
// Its identities are pinned by TestCommitmentIdentities; the state file beside
// the manifest records each occupied slot's body sha256 from the last commit,
// and only the daemon reads it.
func channelShardView(dir string) shardView {
	return shardView{
		viewName: "channel",
		noun:     "channel",
		rowLabel: "channel pointer",
		domain:   channelShardDomain,
		bits:     channelShardBits,
		format:   ChannelShardsFormat,
		dir:      dir,
		shardDir: ChannelShardsDir(dir),
		manifest: ChannelShardsManifestPath(dir),
		state:    filepath.Join(dir, channelShardNames.stateName),
		temp:     channelShardNames.tempPattern,
	}
}

// WriteChannelShards writes the channel view as one file per occupied slot plus
// its manifest into dir, binding them to height, trieHeight, and tipHash. It is
// the cold-path entry point: derive the rows from events in one pass, then
// commit through a fresh set. The daemon holds a ChannelShardSet across its run
// instead, adding each range's rows so a checkpoint commits only the slots those
// rows touch. Only claim_name and update_claim events whose signed value verifies
// against a key its certificate published carry a linkage; supports, spends, unsigned-era
// values, malformed values, and failed verifications add nothing. Rows are sorted
// by channel, claim id, and height, with one
// row kept per item -- the newest declaration wins -- so a rewrite of unchanged
// coverage commits identical bytes. An unchanged slot keeps the file already on
// disk instead; a slot whose last row left is pruned. The commit runs through
// the shared shard primitives in shardstore.go: the state file and the manifest
// are written after the slot files, each write atomic, so a crash never leaves
// a half-written shard set behind a bound manifest.
func WriteChannelShards(dir string, events []chain.Event, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	s := NewChannelShardSet()
	rows, _ := ChannelRowsFrom(events, ChannelKeysFrom(events))
	s.Add(rows)
	return s.Write(dir, height, trieHeight, tipHash)
}

// ChannelKey is one published certificate key and the height its claim event
// arrived at. Verification admits only keys published at or before an item.
type ChannelKey struct {
	Point  []byte
	Height int64
}

// ChannelKeysFrom gathers each certificate claim's public key point, keyed by the
// certificate's display claim ID -- the id a signed item envelope names in its
// channel field. A claim can publish more than one key over its life; every
// distinct key is kept once, with the earliest height it was published at, so an
// item verifies against any key published by then. Republishing the same point
// adds nothing: eligibility and outcome depend only on the point.
func ChannelKeysFrom(events []chain.Event) map[string][]ChannelKey {
	keys := make(map[string][]ChannelKey)
	for _, ev := range events {
		if (ev.Op != opClaimName && ev.Op != opUpdateClaim) || len(ev.Value) == 0 {
			continue
		}
		if pub, ok := claim.CertificatePublicKey(ev.Value); ok {
			keys[ev.ClaimID] = appendChannelKey(keys[ev.ClaimID], ChannelKey{Point: pub, Height: ev.Height})
		}
	}
	return keys
}

// MergeChannelKeys folds src into dst under the same rule ChannelKeysFrom uses:
// a point dst already retains is skipped. Ranges arrive in log order, so the
// earliest publication of a point is the one kept, and a channel that republishes
// its certificate cannot grow the map or the per-item scan.
func MergeChannelKeys(dst, src map[string][]ChannelKey) {
	for k, v := range src {
		for _, e := range v {
			dst[k] = appendChannelKey(dst[k], e)
		}
	}
}

// appendChannelKey adds k unless the same point is already retained. The earliest
// publication of a point governs eligibility for every item: an item eligible for
// a later duplicate is also eligible for the earlier one, and the verification
// outcome depends only on the point.
func appendChannelKey(ks []ChannelKey, k ChannelKey) []ChannelKey {
	for _, e := range ks {
		if bytes.Equal(e.Point, k.Point) {
			return ks
		}
	}
	return append(ks, k)
}

// ChannelStats counts how a batch of events classified under signature
// verification. Signed is every declaring event whose value names a channel;
// Verified those whose signature checks out against a key published at or
// before them; Failed those that check out against none; UnknownKey those whose
// certificate was never gathered; and
// BadOutpoint those with missing or undecodable signing-outpoint material. Rows
// exist only for Verified events, so every exclusion is counted, never silent.
type ChannelStats struct {
	Signed      int
	Verified    int
	Failed      int
	UnknownKey  int
	BadOutpoint int
}

// ChannelRowsFrom decodes each declaring event's value into pointer rows: one
// row per item whose signed envelope names a channel and whose signature verifies
// against one of that channel's published keys, restricted to keys published at
// or before the item's height. A channel may publish more than one key; an
// update re-certificates under a new key without changing the claim id, so items
// signed with either key attribute to the same channel. The restriction keeps
// rows identical across build paths: keys accumulated batch by batch during a
// live scan and keys gathered from the whole coverage resolve each item the
// same way, because a later certificate never retroactively admits an earlier
// item and an earlier one never drops out when its key is superseded. The check
// needs only the
// envelope and the outpoint material, not decodable metadata: a value whose
// wrapped metadata carries an unsupported version still names its signing
// channel, so status is not branched on -- a nil meta or an empty ChannelID
// skips. An item with no gathered key, no usable outpoint, or a failed check
// counts in ChannelStats and stays out of the rows. Rows are sorted by
// channel, claim id, and height, then folded: a claim updating under its
// channel re-signs with the same channel claim ID, so it collapses to its
// newest row instead of duplicating it. The result is the shape
// ChannelShardSet.Add folds further rows into.
func ChannelRowsFrom(events []chain.Event, keys map[string][]ChannelKey) ([]ChannelPointer, ChannelStats) {
	var rows []ChannelPointer
	var st ChannelStats
	for _, ev := range events {
		if (ev.Op != opClaimName && ev.Op != opUpdateClaim) || len(ev.Value) == 0 {
			continue
		}
		m, _ := claim.Decode(ev.Value)
		if m == nil || m.ChannelID == "" {
			// Malformed values carry no envelope to read; unsigned-era values
			// and every earlier form name no channel. Skipped, not fatal.
			continue
		}
		st.Signed++
		published := keys[m.ChannelID]
		if len(published) == 0 {
			st.UnknownKey++
			continue
		}
		outpoint, err := hex.DecodeString(ev.SignOutpoint)
		if err != nil || len(outpoint) == 0 {
			// Pre-verification ranges carry no outpoint material; the digest
			// cannot be rebuilt, so the item stays out. Counted, not fatal.
			st.BadOutpoint++
			continue
		}
		verified := false
		for _, k := range published {
			if k.Height > ev.Height {
				continue // published after the item: not yet attributable
			}
			if claim.VerifySignedValue(ev.Value, k.Point, outpoint) {
				verified = true
				break
			}
		}
		if !verified {
			st.Failed++
			continue
		}
		st.Verified++
		rows = append(rows, ChannelPointer{Channel: m.ChannelID, ClaimID: ev.ClaimID, Name: ev.Name, Height: ev.Height})
	}
	sort.Slice(rows, func(i, j int) bool { return lessChannelPointer(rows[i], rows[j]) })
	// Sorted by height within each item, the newest declaration is the last of
	// each adjacent run; keep it and drop the superseded earlier rows.
	folded := make([]ChannelPointer, 0, len(rows))
	for i := range rows {
		if i+1 < len(rows) && rows[i+1].Channel == rows[i].Channel && rows[i+1].ClaimID == rows[i].ClaimID {
			continue
		}
		folded = append(folded, rows[i])
	}
	return folded, st
}

// lessChannelPointer orders rows by channel, then item claim ID, then height:
// the order a rewrite commits identically and the fold's adjacency depends on.
func lessChannelPointer(a, b ChannelPointer) bool {
	if a.Channel != b.Channel {
		return a.Channel < b.Channel
	}
	if a.ClaimID != b.ClaimID {
		return a.ClaimID < b.ClaimID
	}
	return a.Height < b.Height
}

// ChannelShardSet is the channel view's incremental slot buffers; the fold and
// commit live in SlotSet in shardstore.go. The item equality pairs channel and
// claim id rather than whole rows because a row carries its height: an adjacent
// run of one item collapses to its newest declaration.
type ChannelShardSet = SlotSet[ChannelPointer]

// NewChannelShardSet returns an empty set ready for Add.
func NewChannelShardSet() *ChannelShardSet {
	return newSlotSet(channelShardView, channelShardDomain, channelShardBits,
		func(p ChannelPointer) string { return p.Channel },
		lessChannelPointer,
		func(a, b ChannelPointer) bool { return a.Channel == b.Channel && a.ClaimID == b.ClaimID })
}

// LookupChannel resolves one channel through the view: readers pass the
// display-order claim ID of an @name -- the winners view's row for it -- and
// get that channel's item rows from the one slot the key hashes to. A channel
// with no items reads as no rows rather than an error; a slot whose body does
// not hash to its header's sha256 fails loudly instead of being trusted.
func LookupChannel(dir, channelID string) ([]ChannelPointer, error) {
	return lookupShards[ChannelPointer](channelShardView(dir), channelID, func(p ChannelPointer, key string) bool {
		return p.Channel == key
	})
}

// ChannelShardsBound reports whether the sharded channel view in dir is bound to
// the given checkpoint state.
func ChannelShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	return channelShardView(dir).bound(height, trieHeight, tipHash)
}

// MergeChannelShards folds one range's verified channel pointer rows into the
// sharded channel view in dir, bound to height, trieHeight, and tipHash. Only
// the slots the rows touch are read back (verified against their own headers),
// folded with the same invariant ChannelShardSet.Add applies -- channel, claim
// id, height, one row per item at its newest declaration -- and rewritten;
// untouched occupied slots keep their files and contribute their recorded counts
// to the manifest. An empty rows slice touches nothing and rebinds the manifest.
// A writer state that is missing over existing slot files, legacy-shaped, or
// corrupt fails with ErrShardStateUnusable: only WriteChannelShards over the
// full row set can vouch for those bytes.
func MergeChannelShards(dir string, rows []ChannelPointer, height, trieHeight int64, tipHash string) (*ShardManifest, error) {
	key := func(p ChannelPointer) string { return p.Channel }
	fold := func(existing, batch []ChannelPointer) []ChannelPointer {
		return foldSlotRows(existing, batch, lessChannelPointer,
			func(a, b ChannelPointer) bool { return a.Channel == b.Channel && a.ClaimID == b.ClaimID })
	}
	return mergeCommitShards(channelShardView(dir), rows, fold, height, trieHeight, tipHash, key, key)
}

// ResetChannelShardsShards removes the manifest, writer state, and slot directory so a
// rebuild folds verified coverage from nothing.
func ResetChannelShards(dir string) error { return resetShardArtifacts(channelShardView(dir)) }
