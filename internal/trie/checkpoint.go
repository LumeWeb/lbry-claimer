package trie

import (
	"encoding/gob"
	"fmt"
	"os"
	"path/filepath"

	"github.com/lbryio/lbcd/wire"
)

const (
	checkpointName        = "checkpoint.gob"
	checkpointTempPattern = ".claimer-checkpoint-*"
)

// CheckpointPath is where the resume checkpoint lives inside a trie directory.
func CheckpointPath(dir string) string { return filepath.Join(dir, checkpointName) }

// Checkpoint is the replay state that lbcd's trie does not keep in memory:
// the unspent claim-output scripts. Height and TrieHeight record the chain
// height of the last committed block and the trie's own counter, so a restart
// can tell whether its state matches the ranges on disk and rewind when a
// crash left the trie ahead. Hash binds the checkpoint to that last block.
type Checkpoint struct {
	Height     int64
	TrieHeight int64
	Hash       string
	UTXOs      map[wire.OutPoint][]byte
}

// ExportUTXOs returns a copy of the extractor's unspent claim-output scripts.
func (e *Extractor) ExportUTXOs() map[wire.OutPoint][]byte {
	out := make(map[wire.OutPoint][]byte, len(e.utxos))
	for op, script := range e.utxos {
		out[op] = append([]byte(nil), script...)
	}
	return out
}

// LoadUTXOs replaces the extractor's unspent claim-output scripts.
func (e *Extractor) LoadUTXOs(m map[wire.OutPoint][]byte) {
	e.utxos = make(map[wire.OutPoint][]byte, len(m))
	for op, script := range m {
		e.utxos[op] = append([]byte(nil), script...)
	}
}

// SaveCheckpoint writes the checkpoint atomically: a temp file in the same
// directory, then a rename, so a crash never leaves a half-written checkpoint.
// SaveCheckpoint writes cp atomically. The UTXO map is encoded straight from
// the caller's map; nothing here copies it.
func SaveCheckpoint(path string, cp Checkpoint) error {
	return writeCheckpointFile(path, cp)
}

// SaveCheckpointUTXOs writes a checkpoint whose unspent set is encoded from the
// source map without copying it, for callers that hold the set exclusively.
func SaveCheckpointUTXOs(path string, height, trieHeight int64, hash string, utxos map[wire.OutPoint][]byte) error {
	return writeCheckpointFile(path, Checkpoint{Height: height, TrieHeight: trieHeight, Hash: hash, UTXOs: utxos})
}

// unspent returns the extractor's unspent set for read-only use, such as
// encoding a checkpoint without copying every script.
func (e *Extractor) UnspentUTXOs() map[wire.OutPoint][]byte { return e.utxos }

// AdoptUTXOs takes ownership of m without copying it. The caller must keep m
// exclusively; the extractor mutates its set during scanning. A nil map becomes
// an empty one, because the first claim output written during scanning assigns
// into it and a nil map would panic.
func (e *Extractor) AdoptUTXOs(m map[wire.OutPoint][]byte) {
	if m == nil {
		m = make(map[wire.OutPoint][]byte)
	}
	e.utxos = m
}

func writeCheckpointFile(path string, cp Checkpoint) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, checkpointTempPattern)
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
	if err := gob.NewEncoder(f).Encode(cp); err != nil {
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

// LoadCheckpoint reads a checkpoint written by SaveCheckpoint.
func LoadCheckpoint(path string) (*Checkpoint, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	// Read-only handle: a close error cannot affect the decoded result.
	defer func() { _ = f.Close() }()
	var cp Checkpoint
	if err := gob.NewDecoder(f).Decode(&cp); err != nil {
		return nil, fmt.Errorf("decode checkpoint: %w", err)
	}
	return &cp, nil
}
