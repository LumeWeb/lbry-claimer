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
)

const (
	winnersShardsDirName      = "winners-shards"
	winnersShardsManifestName = "winners-shards-manifest.json"
	winnersShardsTempPattern  = ".claimer-winners-shards-*"
)

// WinnersShardsFormat is written into every winners shards manifest. Like the
// range, index, winners, and entities formats, changing it silently invalidates
// every shard set already written; TestCommitmentIdentities pins it. The domain
// separator below decides which slot a name lands in, so it is pinned by the
// same test: changing either identity moves every name to a different slot.
const (
	WinnersShardsFormat = "lbry-winners-shards/1"
	winnersShardDomain  = "lbry-winners/shards/1\n"
)

// shardBits is the slot count of the sharded winner view: 1<<shardBits slots.
// Measured at chain scale the winner view holds roughly 34.35M rows; at 4,096
// slots one slot is about 2.5 MB, small enough for a reader to fetch whole. A
// flat manifest of 4,096 entries stays under half a megabyte, so this slot
// count needs no sub-manifests.
const shardBits = 12

// WinnersShard locates one slot file inside the shards directory. File is the
// base name within WinnersShardsDir; Count and SHA256 describe its contents so
// a reader verifies a slot before trusting any row from it.
type WinnersShard struct {
	Slot   int    `json:"slot"`
	File   string `json:"file"`
	Count  int    `json:"count"`
	SHA256 string `json:"sha256"`
}

// WinnersShardsManifest binds the shard set to the checkpoint it was derived
// from, so a restart can tell whether the shards match the trie state on disk.
// Bits records the slot count actually used, which makes the layout
// self-describing: LookupWinner resolves a name with the manifest's bits rather
// than a hardcoded count.
type WinnersShardsManifest struct {
	Format     string         `json:"format"`
	Height     int64          `json:"height"`
	TrieHeight int64          `json:"trie_height"`
	TipHash    string         `json:"tip_hash"`
	Bits       int            `json:"bits"`
	Count      int            `json:"count"`
	Slots      []WinnersShard `json:"slots"`
}

// WinnersShardsDir and WinnersShardsManifestPath are where the sharded winner
// view lives inside a trie directory. Slot files sit in their own subdirectory;
// neither the directory nor the manifest name parses as a range, so the range
// walk skips them with the rest of the trie state.
func WinnersShardsDir(dir string) string { return filepath.Join(dir, winnersShardsDirName) }
func WinnersShardsManifestPath(dir string) string {
	return filepath.Join(dir, winnersShardsManifestName)
}

// winnerSlot maps a name to one of 1<<bits slots by hashing the pinned domain
// together with the name. The same name always lands in the same slot, which is
// what lets a reader find a row without scanning every slot.
func winnerSlot(name string, bits int) int {
	h := sha256.Sum256([]byte(winnersShardDomain + name))
	return int(binary.BigEndian.Uint16(h[:]) & (uint16(1)<<uint(bits) - 1))
}

// WriteWinnersShards writes the winner view as one file per occupied slot plus
// its manifest into dir, binding them to height, trieHeight, and tipHash. Rows
// within a slot stay sorted by name, matching winners.jsonl. The manifest is
// written last so it commits to every slot's sha256; each write is atomic, so a
// crash never leaves a half-written shard set behind a bound manifest.
func WriteWinnersShards(dir string, winners map[string]Winner, height, trieHeight int64, tipHash string) (*WinnersShardsManifest, error) {
	names := make([]string, 0, len(winners))
	for name := range winners {
		names = append(names, name)
	}
	sort.Strings(names)

	bySlot := make(map[int][]Winner)
	for _, name := range names {
		slot := winnerSlot(name, shardBits)
		bySlot[slot] = append(bySlot[slot], winners[name])
	}
	slots := make([]int, 0, len(bySlot))
	for slot := range bySlot {
		slots = append(slots, slot)
	}
	sort.Ints(slots)

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(WinnersShardsDir(dir), 0o755); err != nil {
		return nil, err
	}

	m := WinnersShardsManifest{
		Format:     WinnersShardsFormat,
		Height:     height,
		TrieHeight: trieHeight,
		TipHash:    tipHash,
		Bits:       shardBits,
		Count:      len(winners),
	}
	// The previous manifest, when usable, lets an unchanged slot keep the file
	// already on disk instead of committing identical bytes again.
	prev := loadPrevShards(dir)

	m.Slots = make([]WinnersShard, 0, len(slots))
	for _, slot := range slots {
		rows := bySlot[slot]
		var buf bytes.Buffer
		for _, w := range rows {
			line, err := json.Marshal(w)
			if err != nil {
				return nil, fmt.Errorf("marshal winner %q: %w", w.Name, err)
			}
			buf.Write(line)
			buf.WriteByte('\n')
		}
		data := buf.Bytes()
		sum := sha256.Sum256(data)
		sha := hex.EncodeToString(sum[:])
		file := shardFileName(slot)
		path := filepath.Join(WinnersShardsDir(dir), file)
		// Slot files are written atomically, so a crash cannot leave a partial
		// one behind; an unchanged slot's existing file is therefore already
		// correct. An externally tampered slot is not repaired by an unchanged
		// rewrite: it fails loudly at lookup until its name changes or the view
		// rebuilds.
		if old, ok := prev[slot]; ok && old.SHA256 == sha {
			if _, err := os.Stat(path); err == nil {
				m.Slots = append(m.Slots, WinnersShard{Slot: slot, File: file, Count: len(rows), SHA256: sha})
				continue
			}
		}
		if err := writeFileAtomic(path, data, winnersShardsTempPattern); err != nil {
			return nil, err
		}
		m.Slots = append(m.Slots, WinnersShard{Slot: slot, File: file, Count: len(rows), SHA256: sha})
	}

	// A slot whose last winner left must not keep a file. Prune every slot file
	// absent from the new occupied set so the directory holds exactly one file
	// per occupied slot after this write. Only files matching this writer's own
	// naming are removed; temporary files and anything else are left alone.
	keep := make(map[int]bool, len(slots))
	for _, slot := range slots {
		keep[slot] = true
	}
	entries, err := os.ReadDir(WinnersShardsDir(dir))
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		slot, ok := parseShardName(e.Name())
		if !ok || keep[slot] {
			continue
		}
		if err := os.Remove(filepath.Join(WinnersShardsDir(dir), e.Name())); err != nil {
			return nil, fmt.Errorf("prune stale winner shard %q: %w", e.Name(), err)
		}
	}

	md, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal winners shards manifest: %w", err)
	}
	if err := writeFileAtomic(WinnersShardsManifestPath(dir), md, winnersShardsTempPattern); err != nil {
		return nil, err
	}
	return &m, nil
}

func shardFileName(slot int) string { return fmt.Sprintf("%04d.jsonl", slot) }

// parseShardName reports whether name is this writer's slot file for slot. It
// accepts exactly the four-digit .jsonl shape shardFileName produces, so
// temporary files and anything else in the directory are never matched.
func parseShardName(name string) (int, bool) {
	base := strings.TrimSuffix(name, ".jsonl")
	if base == name || len(base) != 4 {
		return 0, false
	}
	for i := 0; i < len(base); i++ {
		if base[i] < '0' || base[i] > '9' {
			return 0, false
		}
	}
	slot, err := strconv.Atoi(base)
	if err != nil || slot < 0 || slot >= 1<<shardBits {
		return 0, false
	}
	return slot, true
}

// loadPrevShards reads the manifest already in dir and returns its slots keyed
// by slot number, or nil when there is nothing usable to compare against: a
// missing or unreadable manifest, or one written with a different slot count,
// whose slot numbers would not line up with this layout.
func loadPrevShards(dir string) map[int]WinnersShard {
	md, err := os.ReadFile(WinnersShardsManifestPath(dir))
	if err != nil {
		return nil
	}
	var m WinnersShardsManifest
	if err := json.Unmarshal(md, &m); err != nil || m.Bits != shardBits {
		return nil
	}
	out := make(map[int]WinnersShard, len(m.Slots))
	for _, s := range m.Slots {
		out[s.Slot] = s
	}
	return out
}

// WinnersShardsBound reports whether the sharded winner view in dir is bound to
// the given checkpoint state: its manifest matches height, trieHeight, and
// tipHash. Unlike EntitiesBound it does not re-hash slot files — that would read
// every shard on every start; LookupWinner verifies each slot's sha256 when a
// reader fetches it instead. A missing or stale manifest is not bound; the
// daemon rebuilds rather than fails. The daemon never reads shard rows back, so
// nothing decodes them here.
func WinnersShardsBound(dir string, height, trieHeight int64, tipHash string) bool {
	md, err := os.ReadFile(WinnersShardsManifestPath(dir))
	if err != nil {
		return false
	}
	var m WinnersShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return false
	}
	return m.Height == height && m.TrieHeight == trieHeight && m.TipHash == tipHash
}

// LookupWinner reads the winner row for name from the sharded winner view in
// dir. A name with no winner — its slot is empty or holds no matching row —
// returns false and no error: readers see no winner rather than a stale one.
// An error means the shard state is missing, unreadable, or tampered with; a
// slot file whose bytes do not hash to the manifest's sha256 is never trusted.
func LookupWinner(dir, name string) (Winner, bool, error) {
	md, err := os.ReadFile(WinnersShardsManifestPath(dir))
	if err != nil {
		return Winner{}, false, err
	}
	var m WinnersShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return Winner{}, false, fmt.Errorf("decode winners shards manifest: %w", err)
	}
	if m.Format != WinnersShardsFormat || m.Bits != shardBits {
		return Winner{}, false, fmt.Errorf("winners shards manifest format %q bits %d, want %q with %d bits", m.Format, m.Bits, WinnersShardsFormat, shardBits)
	}
	slot := winnerSlot(name, m.Bits)
	var entry *WinnersShard
	for i := range m.Slots {
		if m.Slots[i].Slot == slot {
			entry = &m.Slots[i]
			break
		}
	}
	if entry == nil {
		return Winner{}, false, nil
	}
	data, err := os.ReadFile(filepath.Join(WinnersShardsDir(dir), entry.File))
	if err != nil {
		return Winner{}, false, err
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
		return Winner{}, false, fmt.Errorf("winner shard %s hashes to %s, manifest says %s", entry.File, got, entry.SHA256)
	}
	var found *Winner
	count := 0
	dec := json.NewDecoder(bytes.NewReader(data))
	for dec.More() {
		var w Winner
		if err := dec.Decode(&w); err != nil {
			return Winner{}, false, fmt.Errorf("decode winner row: %w", err)
		}
		count++
		if w.Name == name {
			found = &w
		}
	}
	if count != entry.Count {
		return Winner{}, false, fmt.Errorf("winner shard %s holds %d rows, manifest says %d", entry.File, count, entry.Count)
	}
	if found == nil {
		return Winner{}, false, nil
	}
	return *found, true, nil
}
