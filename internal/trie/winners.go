package trie

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/lbryio/lbcd/claimtrie/node"
)

const (
	winnersName         = "winners.jsonl"
	winnersManifestName = "winners-manifest.json"
	winnersTempPattern  = ".claimer-winners-*"
)

// WinnersFormat is written into every winners manifest. Like the range and
// index formats, changing it silently invalidates every winners file already
// written; TestCommitmentIdentities pins it. The domain separator below is
// hashed into every root and is pinned by the same test.
const (
	WinnersFormat = "lbry-winners/1"
	winnersDomain = "lbry-winners/rows/1\n"
)

// Winner is the claim that wins one name at the checkpoint state the winners
// file is bound to. ClaimID and TxID are display order, matching event rows;
// Name is the name as it appears in claim scripts, which is what the trie
// indexes by. A name with no active best claim has no row: readers see no
// winner rather than a stale one.
type Winner struct {
	Name    string `json:"name"`
	ClaimID string `json:"claim_id"`
	TxID    string `json:"txid"`
	Vout    uint32 `json:"vout"`
	Amount  int64  `json:"amount"`
}

// WinnersManifest binds a winners file to the checkpoint it was derived from,
// so a restart can tell whether the file matches the trie state on disk. The
// file is written after the checkpoint, so a crash can leave it stale or
// missing; either way the daemon rebuilds it rather than failing.
type WinnersManifest struct {
	Format     string `json:"format"`
	Height     int64  `json:"height"`
	TrieHeight int64  `json:"trie_height"`
	TipHash    string `json:"tip_hash"`
	Count      int    `json:"count"`
	Root       string `json:"root"`
}

// WinnersPath and WinnersManifestPath are where the winner view lives inside a
// trie directory. The file names do not parse as ranges, so the range walk
// skips them with the rest of the trie state.
func WinnersPath(dir string) string         { return filepath.Join(dir, winnersName) }
func WinnersManifestPath(dir string) string { return filepath.Join(dir, winnersManifestName) }

// WinnerOf extracts the winning row from a name's trie node, using lbcd's own
// best-claim rule. A nil node or a node with no active best claim yields
// false: the name has no winner and should drop out of the file.
func WinnerOf(name string, tn *node.Node) (Winner, bool) {
	if tn == nil || !tn.HasActiveBestClaim() {
		return Winner{}, false
	}
	b := tn.BestClaim
	return Winner{
		Name:    name,
		ClaimID: b.ClaimID.String(),
		TxID:    b.OutPoint.Hash.String(),
		Vout:    b.OutPoint.Index,
		Amount:  b.Amount,
	}, true
}

// WriteWinners writes winners.jsonl (one row per name, sorted) and its
// manifest into dir, binding them to height, trieHeight, and tipHash. The
// manifest is written last so it commits to the file's root. Both writes are
// atomic: a crash never leaves a half-written winner view.
func WriteWinners(dir string, winners map[string]Winner, height, trieHeight int64, tipHash string) (*WinnersManifest, error) {
	names := make([]string, 0, len(winners))
	for name := range winners {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	for _, name := range names {
		line, err := json.Marshal(winners[name])
		if err != nil {
			return nil, fmt.Errorf("marshal winner %q: %w", name, err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	data := buf.Bytes()

	h := sha256.New()
	h.Write([]byte(winnersDomain))
	h.Write(data)
	m := WinnersManifest{
		Format:     WinnersFormat,
		Height:     height,
		TrieHeight: trieHeight,
		TipHash:    tipHash,
		Count:      len(names),
		Root:       hex.EncodeToString(h.Sum(nil)),
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(WinnersPath(dir), data, winnersTempPattern); err != nil {
		return nil, err
	}
	md, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal winners manifest: %w", err)
	}
	if err := writeFileAtomic(WinnersManifestPath(dir), md, winnersTempPattern); err != nil {
		return nil, err
	}
	return &m, nil
}

// WriteWinnersFile derives winners.jsonl from the sharded winner view already
// in dir, streaming its occupied slot files one at a time -- each verified
// against its own header before its rows are trusted -- and emitting rows in
// name order, so the whole file never lives in memory. The bytes are identical
// to WriteWinners over the same winner set: slot rows stay sorted by name and
// the merge keeps global name order, and an empty occupied set writes an empty
// file exactly as an empty map does. It reads the counted writer state beside
// the shards; a missing, legacy-shaped, or corrupt state fails with
// ErrShardStateUnusable and the caller rebuilds the shards from verified
// coverage first. The manifest is written last so it commits to the file's root.
func WriteWinnersFile(dir string, height, trieHeight int64, tipHash string) (*WinnersManifest, error) {
	v := winnersShardView(dir)
	prev, ok := loadShardStateEntries(v.state, v.bits)
	if !ok {
		if shardDirHasSlotFiles(v.shardDir, v.bits) {
			return nil, fmt.Errorf("%w: winners writer state missing or legacy-shaped while slot files exist", ErrShardStateUnusable)
		}
		prev = map[int]slotState{}
	}
	occupied := make([]int, 0, len(prev))
	for slot := range prev {
		occupied = append(occupied, slot)
	}
	sort.Ints(occupied)

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, winnersTempPattern)
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	// Exported artifacts are world-readable, matching writeFileAtomic's
	// discipline; os.CreateTemp defaults to 0600.
	if err := tmp.Chmod(0o644); err != nil {
		_ = os.Remove(tmpName)
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte(winnersDomain))
	w := bufio.NewWriter(tmp)
	count := 0
	err = streamMergeSlots[Winner](v, occupied, func(a, b Winner) bool { return a.Name < b.Name }, func(row Winner) error {
		line, merr := json.Marshal(row)
		if merr != nil {
			return fmt.Errorf("marshal winner %q: %w", row.Name, merr)
		}
		line = append(line, '\n')
		if _, werr := w.Write(line); werr != nil {
			return werr
		}
		h.Write(line)
		count++
		return nil
	})
	if ferr := w.Flush(); err == nil {
		err = ferr
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmpName)
		return nil, err
	}
	if err := os.Rename(tmpName, WinnersPath(dir)); err != nil {
		_ = os.Remove(tmpName)
		return nil, err
	}

	m := WinnersManifest{
		Format:     WinnersFormat,
		Height:     height,
		TrieHeight: trieHeight,
		TipHash:    tipHash,
		Count:      count,
		Root:       hex.EncodeToString(h.Sum(nil)),
	}
	md, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal winners manifest: %w", err)
	}
	if err := writeFileAtomic(WinnersManifestPath(dir), md, winnersTempPattern); err != nil {
		return nil, err
	}
	return &m, nil
}

// LoadWinners reads the winners file and verifies it against its manifest's
// root and count. A missing, corrupt, or tampered file is an error; the caller
// decides whether to rebuild from the trie.
func LoadWinners(dir string) (map[string]Winner, *WinnersManifest, error) {
	md, err := os.ReadFile(WinnersManifestPath(dir))
	if err != nil {
		return nil, nil, err
	}
	var m WinnersManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return nil, nil, fmt.Errorf("decode winners manifest: %w", err)
	}
	data, err := os.ReadFile(WinnersPath(dir))
	if err != nil {
		return nil, nil, err
	}
	h := sha256.New()
	h.Write([]byte(winnersDomain))
	h.Write(data)
	root := hex.EncodeToString(h.Sum(nil))
	if root != m.Root {
		return nil, nil, fmt.Errorf("winners root mismatch: file hashes to %s, manifest says %s", root, m.Root)
	}
	winners := make(map[string]Winner, m.Count)
	dec := json.NewDecoder(bytes.NewReader(data))
	for dec.More() {
		var w Winner
		if err := dec.Decode(&w); err != nil {
			return nil, nil, fmt.Errorf("decode winner row: %w", err)
		}
		winners[w.Name] = w
	}
	if len(winners) != m.Count {
		return nil, nil, fmt.Errorf("winners rows = %d, manifest count = %d", len(winners), m.Count)
	}
	return winners, &m, nil
}
