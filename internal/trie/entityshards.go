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
)

const (
	entityShardsDirName      = "entities-shards"
	entityShardsManifestName = "entities-shards-manifest.json"
	entityShardsTempPattern  = ".claimer-entities-shards-*"
)

// EntityShardsFormat is written into every entity shards manifest. Like the
// range, index, winners, entities, and winners shards formats, changing it
// silently invalidates every shard set already written; TestCommitmentIdentities
// pins it. The domain separator below decides which slot a name lands in, so it
// is pinned by the same test: changing either identity moves every name to a
// different slot.
const (
	EntityShardsFormat  = "lbry-entities-shards/1"
	entitiesShardDomain = "lbry-entities/shards/1\n"
)

// entityShardBits is the slot count of the sharded entity view:
// 1<<entityShardBits slots. Inference from sampled event rows: the entity view
// holds roughly the verified event log regrouped by name, about 28–33 GB at
// chain scale; at 16,384 slots one slot is about 2 MB, the same class a reader
// fetches whole as a winner slot. A flat manifest of 16,384 entries stays near
// 1.5 MB, so this slot count needs no sub-manifests.
const entityShardBits = 14

// EntityShard locates one slot file inside the entity shards directory. File is
// the base name within EntityShardsDir; Count and SHA256 describe its contents
// so a reader verifies a slot before trusting any row from it.
type EntityShard struct {
	Slot   int    `json:"slot"`
	File   string `json:"file"`
	Count  int    `json:"count"`
	SHA256 string `json:"sha256"`
}

// EntityShardsManifest binds the shard set to the checkpoint it was derived
// from, so a restart can tell whether the shards match the trie state on disk.
// Bits records the slot count actually used, which makes the layout
// self-describing: LookupEntity resolves a name with the manifest's bits rather
// than a hardcoded count. Count is the number of entity rows, one per name.
type EntityShardsManifest struct {
	Format     string        `json:"format"`
	Height     int64         `json:"height"`
	TrieHeight int64         `json:"trie_height"`
	TipHash    string        `json:"tip_hash"`
	Bits       int           `json:"bits"`
	Count      int           `json:"count"`
	Slots      []EntityShard `json:"slots"`
}

// EntityShardsDir and EntityShardsManifestPath are where the sharded entity
// view lives inside a trie directory, beside the winners shards. Slot files sit
// in their own subdirectory; neither the directory nor the manifest name parses
// as a range, so the range walk skips them with the rest of the trie state.
func EntityShardsDir(dir string) string { return filepath.Join(dir, entityShardsDirName) }
func EntityShardsManifestPath(dir string) string {
	return filepath.Join(dir, entityShardsManifestName)
}

// entitySlot maps a name to one of 1<<bits slots by hashing the pinned domain
// together with the name. The same name always lands in the same slot, which is
// what lets a reader find a row without scanning every slot. Its domain differs
// from the winner view's, so the two views place names independently.
func entitySlot(name string, bits int) int {
	h := sha256.Sum256([]byte(entitiesShardDomain + name))
	return int(binary.BigEndian.Uint16(h[:]) & (uint16(1)<<uint(bits) - 1))
}

// WriteEntityShards writes the entity view as one file per occupied slot plus
// its manifest into dir, binding them to height, trieHeight, and tipHash. Rows
// within a slot stay sorted by name, matching entities.jsonl, which shares the
// grouping source. An unchanged slot keeps the file already on disk instead of
// committing identical bytes again; a slot whose last row left is pruned. The
// manifest is written last so it commits to every slot's sha256; each write is
// atomic, so a crash never leaves a half-written shard set behind a bound
// manifest.
func WriteEntityShards(dir string, events []chain.Event, winners map[string]Winner, height, trieHeight int64, tipHash string) (*EntityShardsManifest, error) {
	rows, _ := groupEntities(events, winners)
	return writeEntityShardsFile(dir, rows, height, trieHeight, tipHash)
}

// writeEntityShardsFile distributes the grouped rows across the slot files and
// writes the shard manifest. A slot whose grouped bytes are unchanged since the
// previous manifest keeps its existing file; the manifest is written last.
func writeEntityShardsFile(dir string, rows []Entity, height, trieHeight int64, tipHash string) (*EntityShardsManifest, error) {
	bySlot := make(map[int][]Entity)
	for _, row := range rows {
		slot := entitySlot(row.Name, entityShardBits)
		bySlot[slot] = append(bySlot[slot], row)
	}
	slots := make([]int, 0, len(bySlot))
	for slot := range bySlot {
		slots = append(slots, slot)
	}
	sort.Ints(slots)

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(EntityShardsDir(dir), 0o755); err != nil {
		return nil, err
	}

	m := EntityShardsManifest{
		Format:     EntityShardsFormat,
		Height:     height,
		TrieHeight: trieHeight,
		TipHash:    tipHash,
		Bits:       entityShardBits,
		Count:      len(rows),
	}
	// The previous manifest, when usable, lets an unchanged slot keep the file
	// already on disk instead of committing identical bytes again.
	prev := loadPrevEntityShards(dir)

	m.Slots = make([]EntityShard, 0, len(slots))
	for _, slot := range slots {
		rows := bySlot[slot]
		var buf bytes.Buffer
		for _, row := range rows {
			line, err := json.Marshal(row)
			if err != nil {
				return nil, fmt.Errorf("marshal entity %q: %w", row.Name, err)
			}
			buf.Write(line)
			buf.WriteByte('\n')
		}
		data := buf.Bytes()
		sum := sha256.Sum256(data)
		sha := hex.EncodeToString(sum[:])
		file := entityShardFileName(slot)
		path := filepath.Join(EntityShardsDir(dir), file)
		// Slot files are written atomically, so a crash cannot leave a partial
		// one behind; an unchanged slot's existing file is therefore already
		// correct. An externally tampered slot is not repaired by an unchanged
		// rewrite: it fails loudly at lookup until its name changes or the view
		// rebuilds.
		if old, ok := prev[slot]; ok && old.SHA256 == sha {
			if _, err := os.Stat(path); err == nil {
				m.Slots = append(m.Slots, EntityShard{Slot: slot, File: file, Count: len(rows), SHA256: sha})
				continue
			}
		}
		if err := writeFileAtomic(path, data, entityShardsTempPattern); err != nil {
			return nil, err
		}
		m.Slots = append(m.Slots, EntityShard{Slot: slot, File: file, Count: len(rows), SHA256: sha})
	}

	// A slot whose last entity row left must not keep a file. Prune every slot
	// file absent from the new occupied set so the directory holds exactly one
	// file per occupied slot after this write. Only files matching this writer's
	// own naming are removed; temporary files and anything else are left alone.
	keep := make(map[int]bool, len(slots))
	for _, slot := range slots {
		keep[slot] = true
	}
	entries, err := os.ReadDir(EntityShardsDir(dir))
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		slot, ok := parseEntityShardName(e.Name())
		if !ok || keep[slot] {
			continue
		}
		if err := os.Remove(filepath.Join(EntityShardsDir(dir), e.Name())); err != nil {
			return nil, fmt.Errorf("prune stale entity shard %q: %w", e.Name(), err)
		}
	}

	md, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal entity shards manifest: %w", err)
	}
	if err := writeFileAtomic(EntityShardsManifestPath(dir), md, entityShardsTempPattern); err != nil {
		return nil, err
	}
	return &m, nil
}

// entityShardFileName names one slot file. The entity view takes more slots
// than the winner view, so its names are five digits wide; each view owns its
// own file shape.
func entityShardFileName(slot int) string { return fmt.Sprintf("%05d.jsonl", slot) }

// parseEntityShardName reports whether name is this writer's slot file for
// slot. It accepts exactly the five-digit .jsonl shape entityShardFileName
// produces, so temporary files and anything else in the directory are never
// matched.
func parseEntityShardName(name string) (int, bool) {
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
	if err != nil || slot < 0 || slot >= 1<<entityShardBits {
		return 0, false
	}
	return slot, true
}

// loadPrevEntityShards reads the manifest already in dir and returns its slots
// keyed by slot number, or nil when there is nothing usable to compare against:
// a missing or unreadable manifest, or one written with a different slot count,
// whose slot numbers would not line up with this layout.
func loadPrevEntityShards(dir string) map[int]EntityShard {
	md, err := os.ReadFile(EntityShardsManifestPath(dir))
	if err != nil {
		return nil
	}
	var m EntityShardsManifest
	if err := json.Unmarshal(md, &m); err != nil || m.Bits != entityShardBits {
		return nil
	}
	out := make(map[int]EntityShard, len(m.Slots))
	for _, s := range m.Slots {
		out[s.Slot] = s
	}
	return out
}

// EntityShardsBound reports whether the sharded entity view in dir is bound to
// the given checkpoint state: its manifest matches height, trieHeight, and
// tipHash. Like WinnersShardsBound it does not re-hash slot files — that would
// read every shard on every start; LookupEntity verifies each slot's sha256 when
// a reader fetches it instead. A missing or stale manifest is not bound; the
// daemon rebuilds rather than fails. The daemon never reads shard rows back, so
// nothing decodes them here.
func EntityShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	md, err := os.ReadFile(EntityShardsManifestPath(dir))
	if err != nil {
		return false
	}
	var m EntityShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return false
	}
	return m.Height == height && m.TrieHeight == trieHeight && m.TipHash == tipHash
}

// LookupEntity reads the entity row for name from the sharded entity view in
// dir. A name with no entity — its slot is empty or holds no matching row —
// returns false and no error: readers see no entity rather than a stale one. An
// error means the shard state is missing, unreadable, or tampered with; a slot
// file whose bytes do not hash to the manifest's sha256 is never trusted.
func LookupEntity(dir, name string) (Entity, bool, error) {
	md, err := os.ReadFile(EntityShardsManifestPath(dir))
	if err != nil {
		return Entity{}, false, err
	}
	var m EntityShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return Entity{}, false, fmt.Errorf("decode entity shards manifest: %w", err)
	}
	if m.Format != EntityShardsFormat || m.Bits != entityShardBits {
		return Entity{}, false, fmt.Errorf("entity shards manifest format %q bits %d, want %q with %d bits", m.Format, m.Bits, EntityShardsFormat, entityShardBits)
	}
	slot := entitySlot(name, m.Bits)
	var entry *EntityShard
	for i := range m.Slots {
		if m.Slots[i].Slot == slot {
			entry = &m.Slots[i]
			break
		}
	}
	if entry == nil {
		return Entity{}, false, nil
	}
	data, err := os.ReadFile(filepath.Join(EntityShardsDir(dir), entry.File))
	if err != nil {
		return Entity{}, false, err
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
		return Entity{}, false, fmt.Errorf("entity shard %s hashes to %s, manifest says %s", entry.File, got, entry.SHA256)
	}
	var found *Entity
	count := 0
	dec := json.NewDecoder(bytes.NewReader(data))
	for dec.More() {
		var e Entity
		if err := dec.Decode(&e); err != nil {
			return Entity{}, false, fmt.Errorf("decode entity row: %w", err)
		}
		count++
		if e.Name == name {
			found = &e
		}
	}
	if count != entry.Count {
		return Entity{}, false, fmt.Errorf("entity shard %s holds %d rows, manifest says %d", entry.File, count, entry.Count)
	}
	if found == nil {
		return Entity{}, false, nil
	}
	return *found, true, nil
}
