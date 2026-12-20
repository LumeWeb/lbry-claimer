package trie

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

const (
	entitiesName         = "entities.jsonl"
	entitiesManifestName = "entities-manifest.json"
	entitiesTempPattern  = ".claimer-entities-*"
)

// Event op names, mirroring chain.OpName and claim.OpClaimSpend. The entity
// view groups claim records only: creates and updates carry their name on the
// row; spends carry the claim id alone. A support is a bet on a claim, not a
// record of it, so support rows stay out.
const (
	opClaimName   = "claim_name"
	opUpdateClaim = "update_claim"
	opClaimSpend  = "claim_spend"
)

// EntitiesFormat is written into every entities manifest, like the winners and
// index formats. Changing it silently invalidates every entities file already
// written; TestCommitmentIdentities pins it along with the domain below. The
// domain separator is hashed into every root and pinned by the same test.
const (
	EntitiesFormat = "lbry-entities/1"
	entitiesDomain = "lbry-entities/rows/1\n"
)

// Entity is everything verified for one name: its claims grouped by claim id.
// Independent claims from different users share a name and each is a content
// entity of its own; the winner flag marks the claim that wins the name at the
// checkpoint state the file is bound to, and non-winners stay equally
// reachable. A name with no claim records has no row.
type Entity struct {
	Name   string        `json:"name"`
	Claims []EntityClaim `json:"claims"`
}

// EntityClaim is one claim under a name: its records in height order, and
// whether it wins the name at the bound checkpoint state. Records are event
// rows as the log stores them; spend rows attach by claim id even though their
// name field is empty.
type EntityClaim struct {
	ClaimID string        `json:"claim_id"`
	Winner  bool          `json:"winner,omitempty"`
	Records []chain.Event `json:"records"`
}

// EntitiesManifest binds an entities file to the checkpoint it was derived
// from, mirroring WinnersManifest. The file is written after the checkpoint,
// so a crash can leave it stale or missing; either way the daemon rebuilds it
// rather than failing.
type EntitiesManifest struct {
	Format     string `json:"format"`
	Height     int64  `json:"height"`
	TrieHeight int64  `json:"trie_height"`
	TipHash    string `json:"tip_hash"`
	NameCount  int    `json:"name_count"`
	ClaimCount int    `json:"claim_count"`
	Root       string `json:"root"`
}

// EntitiesPath and EntitiesManifestPath are where the entity view lives inside
// a trie directory, beside the winners file. The names do not parse as ranges,
// so the range walk skips them with the rest of the trie state.
func EntitiesPath(dir string) string         { return filepath.Join(dir, entitiesName) }
func EntitiesManifestPath(dir string) string { return filepath.Join(dir, entitiesManifestName) }

// WriteEntities groups events into one row per name and writes entities.jsonl
// and its manifest into dir, bound to height, trieHeight, and tipHash. winners
// maps a name to its winning claim; the matching claim id is flagged in the
// row. Rows are sorted by name, claims by claim id, records by height then tx
// id. The manifest is written last so it commits to the file's root; both
// writes are atomic, and both files are world-readable like the other exports.
func WriteEntities(dir string, events []chain.Event, winners map[string]Winner, height, trieHeight int64, tipHash string) (*EntitiesManifest, error) {
	rows, claimCount := groupEntities(events, winners)
	return writeEntitiesFile(dir, rows, claimCount, height, trieHeight, tipHash)
}

// WriteEntityViews groups events once and writes both entity views — the
// entities file and its shard projection — bound to the same checkpoint state.
// The commit window uses it so one range pays one grouping pass for both
// outputs instead of two. Each view keeps the write order, manifest, and
// atomicity it has when written alone; the bytes are identical either way,
// pinned by TestWriteEntityViewsMatchesIndividualWrites.
func WriteEntityViews(dir string, events []chain.Event, winners map[string]Winner, height, trieHeight int64, tipHash string) (*EntitiesManifest, *EntityShardsManifest, error) {
	rows, claimCount := groupEntities(events, winners)
	entities, err := writeEntitiesFile(dir, rows, claimCount, height, trieHeight, tipHash)
	if err != nil {
		return nil, nil, err
	}
	shards, err := writeEntityShardsFile(dir, rows, height, trieHeight, tipHash)
	if err != nil {
		return entities, nil, err
	}
	return entities, shards, nil
}

// writeEntitiesFile marshals the grouped rows to entities.jsonl and writes its
// manifest. The file is rewritten whole on every call.
func writeEntitiesFile(dir string, rows []Entity, claimCount int, height, trieHeight int64, tipHash string) (*EntitiesManifest, error) {
	var buf bytes.Buffer
	for _, entity := range rows {
		line, err := json.Marshal(entity)
		if err != nil {
			return nil, fmt.Errorf("marshal entity %q: %w", entity.Name, err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	data := buf.Bytes()

	h := sha256.New()
	h.Write([]byte(entitiesDomain))
	h.Write(data)
	m := EntitiesManifest{
		Format:     EntitiesFormat,
		Height:     height,
		TrieHeight: trieHeight,
		TipHash:    tipHash,
		NameCount:  len(rows),
		ClaimCount: claimCount,
		Root:       hex.EncodeToString(h.Sum(nil)),
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(EntitiesPath(dir), data, entitiesTempPattern); err != nil {
		return nil, err
	}
	md, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal entities manifest: %w", err)
	}
	if err := writeFileAtomic(EntitiesManifestPath(dir), md, entitiesTempPattern); err != nil {
		return nil, err
	}
	return &m, nil
}

// groupEntities groups events into one row per name and records each claim's
// events under it. winners maps a name to its winning claim; the matching claim
// id is flagged in the row. Rows come back sorted by name, claims by claim id,
// records by height then tx id. Creates and updates carry their name on the
// row; spends attach by claim id even though their name field is empty;
// unresolved or orphan spend rows are dropped; support rows stay out.
// WriteEntities and WriteEntityShards share this source so both views group
// identically.
func groupEntities(events []chain.Event, winners map[string]Winner) ([]Entity, int) {
	// records maps name -> claim id -> rows. nameOrder keeps first-seen order
	// only so the sort below has a stable input; owner maps a claim id to the
	// name that created it, which is how spend rows find their entity.
	records := make(map[string]map[string][]chain.Event)
	nameOrder := make([]string, 0, len(records))
	owner := make(map[string]string)

	for _, ev := range events {
		switch ev.Op {
		case opClaimName, opUpdateClaim:
			if ev.Name == "" || ev.ClaimID == "" {
				continue
			}
			byClaim, ok := records[ev.Name]
			if !ok {
				byClaim = make(map[string][]chain.Event)
				records[ev.Name] = byClaim
				nameOrder = append(nameOrder, ev.Name)
			}
			byClaim[ev.ClaimID] = append(byClaim[ev.ClaimID], ev)
			owner[ev.ClaimID] = ev.Name
		case opClaimSpend:
			if ev.ClaimID == "" {
				continue // unresolved spend: nothing to attach it to
			}
			name, ok := owner[ev.ClaimID]
			if !ok {
				continue // spend of a claim this coverage never saw created
			}
			records[name][ev.ClaimID] = append(records[name][ev.ClaimID], ev)
		}
	}
	sort.Strings(nameOrder)

	rows := make([]Entity, 0, len(nameOrder))
	claimCount := 0
	for _, name := range nameOrder {
		byClaim := records[name]
		claimIDs := make([]string, 0, len(byClaim))
		for id := range byClaim {
			claimIDs = append(claimIDs, id)
		}
		sort.Strings(claimIDs)

		entity := Entity{Name: name}
		for _, id := range claimIDs {
			recs := byClaim[id]
			sort.SliceStable(recs, func(i, j int) bool {
				if recs[i].Height != recs[j].Height {
					return recs[i].Height < recs[j].Height
				}
				return recs[i].TxID < recs[j].TxID
			})
			c := EntityClaim{ClaimID: id, Records: recs}
			if w, ok := winners[name]; ok && w.ClaimID == id {
				c.Winner = true
			}
			entity.Claims = append(entity.Claims, c)
			claimCount++
		}
		rows = append(rows, entity)
	}
	return rows, claimCount
}

// EntitiesBound reports whether the entities file in dir is bound to the given
// checkpoint state: its manifest matches height, trieHeight, and tipHash, and
// the file still hashes to the manifest's root. A missing, unreadable, stale,
// or tampered file is not bound; the caller rebuilds rather than fails. The
// daemon never reads entity rows back, so nothing decodes them here.
func EntitiesBound(dir string, height, trieHeight int64, tipHash string) bool {
	md, err := os.ReadFile(EntitiesManifestPath(dir))
	if err != nil {
		return false
	}
	var m EntitiesManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return false
	}
	if m.Height != height || m.TrieHeight != trieHeight || m.TipHash != tipHash {
		return false
	}
	data, err := os.ReadFile(EntitiesPath(dir))
	if err != nil {
		return false
	}
	h := sha256.New()
	h.Write([]byte(entitiesDomain))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil)) == m.Root
}
