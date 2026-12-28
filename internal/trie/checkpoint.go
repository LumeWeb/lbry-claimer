package trie

import (
	"bufio"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/wire"
)

const (
	checkpointName        = "checkpoint.gob"
	checkpointTempPattern = ".claimer-checkpoint-*"

	// checkpointStreamMagic opens a streamed checkpoint. A file without it is a
	// gob checkpoint written by an earlier build, and still loads.
	checkpointStreamMagic = "CLCKPT1\x00"

	// recSize is one outpoint on disk: the whole txid, then the output index.
	recSize = chainhash.HashSize + 4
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
	var rec [recSize]byte
	for op, script := range cp.UTXOs {
		if err := binary.Write(w, binary.LittleEndian, uint32(len(script))); err != nil {
			return err
		}
		copy(rec[:chainhash.HashSize], op.Hash[:])
		binary.LittleEndian.PutUint32(rec[chainhash.HashSize:], op.Index)
		if _, err := w.Write(rec[:]); err != nil {
			return err
		}
		if _, err := w.Write(script); err != nil {
			return err
		}
	}
	return binary.Write(w, binary.LittleEndian, uint32(0))
}

// readCheckpointStream decodes a streamed checkpoint. It returns ok=false when
// the file is not streamed, so the caller can fall back to gob.
func readCheckpointStream(r io.Reader) (*Checkpoint, bool, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	head := make([]byte, len(checkpointStreamMagic))
	if _, err := io.ReadFull(br, head); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if string(head) != checkpointStreamMagic {
		return nil, false, nil
	}
	var cp Checkpoint
	if err := binary.Read(br, binary.LittleEndian, &cp.Height); err != nil {
		return nil, true, fmt.Errorf("read checkpoint height: %w", err)
	}
	if err := binary.Read(br, binary.LittleEndian, &cp.TrieHeight); err != nil {
		return nil, true, fmt.Errorf("read trie height: %w", err)
	}
	hashLen := make([]byte, 4)
	if _, err := io.ReadFull(br, hashLen); err != nil {
		return nil, true, fmt.Errorf("read hash length: %w", err)
	}
	hash, err := readLengthPrefixed(br, binary.LittleEndian.Uint32(hashLen))
	if err != nil {
		return nil, true, fmt.Errorf("read tip hash: %w", err)
	}
	cp.Hash = string(hash)
	cp.UTXOs = map[wire.OutPoint][]byte{}
	var rec [recSize]byte
	lenBuf := make([]byte, 4)
	for {
		if _, err := io.ReadFull(br, lenBuf); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, true, errors.New("truncated unspent record")
			}
			return nil, true, err
		}
		n := binary.LittleEndian.Uint32(lenBuf)
		if n == 0 {
			return &cp, true, nil
		}
		if _, err := io.ReadFull(br, rec[:]); err != nil {
			return nil, true, errors.New("truncated unspent outpoint")
		}
		var op wire.OutPoint
		copy(op.Hash[:], rec[:chainhash.HashSize])
		op.Index = binary.LittleEndian.Uint32(rec[chainhash.HashSize:])
		script, err := readLengthPrefixed(br, n)
		if err != nil {
			return nil, true, fmt.Errorf("unspent script: %w", err)
		}
		cp.UTXOs[op] = script
	}
}

// LoadCheckpoint reads a checkpoint written by SaveCheckpoint.
func LoadCheckpoint(path string) (*Checkpoint, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	// Read-only handle: a close error cannot affect the decoded result.
	defer func() { _ = f.Close() }()
	if cp, streamed, err := readCheckpointStream(f); streamed {
		if err != nil {
			return nil, err
		}
		return cp, nil
	} else if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	var cp Checkpoint
	if err := gob.NewDecoder(f).Decode(&cp); err != nil {
		return nil, fmt.Errorf("decode checkpoint: %w", err)
	}
	return &cp, nil
}

// maxRecordBytes bounds one record's payload. Claim scripts are kilobytes; a
// length beyond this bound is corruption, and refusing it keeps a bad file from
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
