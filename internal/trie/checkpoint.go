package trie

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/claimtrie/change"
	"github.com/lbryio/lbcd/wire"
)

const (
	checkpointName        = "checkpoint.gob"
	checkpointTempPattern = ".claimer-checkpoint-*"

	// checkpointStreamMagic opens a checkpoint of counted unspent identities. Any
	// other prefix is refused, and a file whose bytes outlast its counted records
	// is refused too, so a layout this build did not write never loads.
	checkpointStreamMagic = "CLCKPT1\x00"

	// recSize is one outpoint on disk: the whole txid, then the output index.
	recSize = chainhash.HashSize + 4
)

// CheckpointPath is where the resume checkpoint lives inside a trie directory.
func CheckpointPath(dir string) string { return filepath.Join(dir, checkpointName) }

// Unspent is one retained claim output identity: what a later spend reads back
// from the script it was registered with.
type Unspent struct {
	Name    []byte
	Opcode  byte
	ClaimID change.ClaimID
}

// Checkpoint is the replay state lbcd's trie does not keep in memory: the
// unspent claim-output identities, bound to Height, TrieHeight and Hash so a
// restart can tell whether its state matches the ranges on disk.
type Checkpoint struct {
	Height     int64
	TrieHeight int64
	Hash       string
	UTXOs      map[wire.OutPoint]Unspent
}

// ExportUTXOs returns a copy of the extractor's unspent identities.
func (e *Extractor) ExportUTXOs() map[wire.OutPoint]Unspent {
	out := make(map[wire.OutPoint]Unspent, len(e.utxos))
	for op, id := range e.utxos {
		out[op] = id
	}
	return out
}

// LoadUTXOs replaces the extractor's unspent identities.
func (e *Extractor) LoadUTXOs(m map[wire.OutPoint]Unspent) {
	e.utxos = make(map[wire.OutPoint]Unspent, len(m))
	for op, id := range m {
		e.utxos[op] = id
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
func SaveCheckpointUTXOs(path string, height, trieHeight int64, hash string, utxos map[wire.OutPoint]Unspent) error {
	return writeCheckpointFile(path, Checkpoint{Height: height, TrieHeight: trieHeight, Hash: hash, UTXOs: utxos})
}

// UnspentUTXOs returns the extractor's unspent set for read-only use, such as
// encoding a checkpoint without copying every identity.
func (e *Extractor) UnspentUTXOs() map[wire.OutPoint]Unspent { return e.utxos }

// AdoptUTXOs takes ownership of m without copying it. The caller must keep m
// exclusively; the extractor mutates its set during scanning. A nil map becomes
// an empty one, because the first claim output written during scanning assigns
// into it and a nil map would panic.
func (e *Extractor) AdoptUTXOs(m map[wire.OutPoint]Unspent) {
	if m == nil {
		m = make(map[wire.OutPoint]Unspent)
	}
	e.utxos = m
}

// writeCheckpointFile streams a checkpoint to a temp file and renames it, so a
// crash never leaves a half-written file. The unspent set is written record by
// record: gob buffers an entire map before emitting it, which held a second copy
// of a gigabyte-scale set alive on every range's checkpoint write.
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
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	w := bufio.NewWriterSize(f, 1<<20)
	if err := writeCheckpointStream(w, cp); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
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

func writeCheckpointStream(w *bufio.Writer, cp Checkpoint) error {
	if _, err := w.WriteString(checkpointStreamMagic); err != nil {
		return err
	}
	if err := binary.Write(w, binary.LittleEndian, cp.Height); err != nil {
		return err
	}
	if err := binary.Write(w, binary.LittleEndian, cp.TrieHeight); err != nil {
		return err
	}
	if err := binary.Write(w, binary.LittleEndian, uint32(len(cp.Hash))); err != nil {
		return err
	}
	if _, err := w.WriteString(cp.Hash); err != nil {
		return err
	}
	// An explicit count, not a zero terminator: an empty claim name has a zero
	// length prefix, which would read as the end of the records.
	if err := binary.Write(w, binary.LittleEndian, uint32(len(cp.UTXOs))); err != nil {
		return err
	}
	var rec [recSize]byte
	for op, id := range cp.UTXOs {
		if err := binary.Write(w, binary.LittleEndian, uint32(len(id.Name))); err != nil {
			return err
		}
		if _, err := w.Write(id.Name); err != nil {
			return err
		}
		copy(rec[:chainhash.HashSize], op.Hash[:])
		binary.LittleEndian.PutUint32(rec[chainhash.HashSize:], op.Index)
		if _, err := w.Write(rec[:]); err != nil {
			return err
		}
		if err := w.WriteByte(id.Opcode); err != nil {
			return err
		}
		if _, err := w.Write(id.ClaimID[:]); err != nil {
			return err
		}
	}
	return nil
}

// readCheckpointStream decodes a streamed checkpoint. A file that does not open
// with the identity-stream magic is refused rather than guessed at.
func readCheckpointStream(r io.Reader) (*Checkpoint, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	head := make([]byte, len(checkpointStreamMagic))
	if _, err := io.ReadFull(br, head); err != nil {
		return nil, fmt.Errorf("read checkpoint format: %w", err)
	}
	if string(head) != checkpointStreamMagic {
		return nil, errors.New("checkpoint is not an identity stream; rebuild the trie state from verified coverage")
	}
	var cp Checkpoint
	if err := binary.Read(br, binary.LittleEndian, &cp.Height); err != nil {
		return nil, fmt.Errorf("read checkpoint height: %w", err)
	}
	if err := binary.Read(br, binary.LittleEndian, &cp.TrieHeight); err != nil {
		return nil, fmt.Errorf("read trie height: %w", err)
	}
	hashLen := make([]byte, 4)
	if _, err := io.ReadFull(br, hashLen); err != nil {
		return nil, fmt.Errorf("read hash length: %w", err)
	}
	hash, err := readLengthPrefixed(br, binary.LittleEndian.Uint32(hashLen))
	if err != nil {
		return nil, fmt.Errorf("read tip hash: %w", err)
	}
	cp.Hash = string(hash)
	cp.UTXOs = map[wire.OutPoint]Unspent{}
	countLen := make([]byte, 4)
	if _, err := io.ReadFull(br, countLen); err != nil {
		return nil, fmt.Errorf("read unspent record count: %w", err)
	}
	count := binary.LittleEndian.Uint32(countLen)
	var rec [recSize]byte
	lenBuf := make([]byte, 4)
	for i := uint32(0); i < count; i++ {
		if _, err := io.ReadFull(br, lenBuf); err != nil {
			return nil, fmt.Errorf("read unspent name length: %w", err)
		}
		n := binary.LittleEndian.Uint32(lenBuf)
		name, err := readLengthPrefixed(br, n)
		if err != nil {
			return nil, fmt.Errorf("unspent name: %w", err)
		}
		if _, err := io.ReadFull(br, rec[:]); err != nil {
			return nil, fmt.Errorf("truncated unspent outpoint: %w", err)
		}
		var op wire.OutPoint
		copy(op.Hash[:], rec[:chainhash.HashSize])
		op.Index = binary.LittleEndian.Uint32(rec[chainhash.HashSize:])
		id := Unspent{Name: name}
		if err := binary.Read(br, binary.LittleEndian, &id.Opcode); err != nil {
			return nil, fmt.Errorf("unspent opcode: %w", err)
		}
		if _, err := io.ReadFull(br, id.ClaimID[:]); err != nil {
			return nil, fmt.Errorf("truncated unspent claim id: %w", err)
		}
		cp.UTXOs[op] = id
	}
	var tail [1]byte
	if _, err := br.Read(tail[:]); !errors.Is(err, io.EOF) {
		return nil, errors.New("checkpoint has bytes past its counted records; rebuild the trie state from verified coverage")
	}
	return &cp, nil
}

// LoadCheckpoint reads a checkpoint written by SaveCheckpoint. A checkpoint in an
// older format errors instead of loading, so the daemon treats it as unusable
// state and rebuilds.
func LoadCheckpoint(path string) (*Checkpoint, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	// Read-only handle: a close error cannot affect the decoded result.
	defer func() { _ = f.Close() }()
	return readCheckpointStream(f)
}

// maxRecordBytes bounds one record's payload. A claim name is far below it; a
// declared length above it is corruption, and refusing it keeps a bad file from
// making the loader reserve memory the chain never holds.
const maxRecordBytes = 4 << 20

// readLengthPrefixed reads exactly n bytes into a buffer sized for them: growing
// as bytes arrive would keep double the payload alive across every record.
func readLengthPrefixed(r io.Reader, n uint32) ([]byte, error) {
	if n > maxRecordBytes {
		return nil, fmt.Errorf("record length %d exceeds %d bytes", n, maxRecordBytes)
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}
