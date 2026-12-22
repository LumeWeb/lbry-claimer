package scan

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/lbryio/lbcd/wire"
	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
	lbrychain "go.lumeweb.com/liblbry/chain"
)

func Verify(dir string) (*Manifest, error) {
	m, err := readManifest(filepath.Join(dir, manifestName))
	if err != nil {
		return nil, err
	}
	if m.Format != Format {
		return nil, fmt.Errorf("manifest format %q, want %q", m.Format, Format)
	}
	if m.From < 0 || m.To < m.From {
		return nil, fmt.Errorf("manifest range %d..%d", m.From, m.To)
	}
	if m.HeaderCount != int(m.To-m.From+1) {
		return nil, fmt.Errorf("header count %d does not cover %d..%d", m.HeaderCount, m.From, m.To)
	}
	headerRoot, headers, parsed, err := verifyHeaders(filepath.Join(dir, headersName), m.From)
	if err != nil {
		return nil, err
	}
	if len(headers) != m.HeaderCount {
		return nil, fmt.Errorf("headers count %d, manifest says %d", len(headers), m.HeaderCount)
	}
	if headerRoot != m.HeaderRoot {
		return nil, fmt.Errorf("header root %s, manifest says %s", headerRoot, m.HeaderRoot)
	}
	for i, hdr := range parsed {
		if err := lbrychain.VerifyPoW(lbrychain.LBRYParams(), hdr); err != nil {
			return nil, fmt.Errorf("height %d: %w", m.From+int64(i), err)
		}
	}
	if _, err := lbrychain.VerifyDifficulty(lbrychain.LBRYParams(), parsed); err != nil {
		return nil, fmt.Errorf("difficulty: %w", err)
	}
	headerByHeight := make(map[int64]HeaderRecord, len(headers))
	for _, rec := range headers {
		headerByHeight[rec.Height] = rec
	}
	txIDRoot, blocks, err := verifyBlockTxIDs(filepath.Join(dir, txidsName), headerByHeight, m.From, m.To)
	if err != nil {
		return nil, err
	}
	if txIDRoot != m.TxIDRoot {
		return nil, fmt.Errorf("txid root %s, manifest says %s", txIDRoot, m.TxIDRoot)
	}
	if len(headers) > 0 && headers[len(headers)-1].Hash != m.TipHash {
		return nil, fmt.Errorf("tip hash %s, manifest says %s", headers[len(headers)-1].Hash, m.TipHash)
	}
	// Bind the manifest's link field to the first header, so a manifest cannot
	// claim a predecessor the headers do not have.
	if len(headers) > 0 && headers[0].PrevHash != m.PrevHash {
		return nil, fmt.Errorf("prev hash %s, manifest says %s", headers[0].PrevHash, m.PrevHash)
	}
	eventRoot, events, err := verifyEvents(filepath.Join(dir, eventsName), m.From, m.To)
	if err != nil {
		return nil, err
	}
	if len(events) != m.EventCount {
		return nil, fmt.Errorf("events count %d, manifest says %d", len(events), m.EventCount)
	}
	if eventRoot != m.EventRoot {
		return nil, fmt.Errorf("event root %s, manifest says %s", eventRoot, m.EventRoot)
	}
	if m.ValueRoot != "" {
		valued := 0
		for _, ev := range events {
			if ev.ValueLen > 0 {
				valued++
			}
		}
		if valued != m.ValueCount {
			return nil, fmt.Errorf("value count %d, events carry %d valued rows", m.ValueCount, valued)
		}
		if err := verifyValues(filepath.Join(dir, valuesName), m); err != nil {
			return nil, err
		}
	}
	if err := claim.CheckSpendEvents(events); err != nil {
		return nil, err
	}
	if err := verifyEventInclusion(events, blocks); err != nil {
		return nil, err
	}
	return m, nil
}

func readManifest(path string) (*Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	return &m, nil
}

// verifyHeaders reads the flat run of 112-byte headers, rebuilds the records
// by parsing each one, and returns the root over the raw bytes.
//
// The old JSON form carried hash, merkle root, claimtrie root, timestamp and
// bits alongside the raw header, and verify compared the two against each
// other. That comparison could only catch a corrupt file disagreeing with
// itself. Parsed from raw bytes there is nothing to disagree with, so those
// checks are gone; what remains is the part that matters: the byte count, the
// prev-hash links, the root over the bytes, and the checks the caller makes
// against the manifest.
func verifyHeaders(path string, from int64) (string, []HeaderRecord, []*wire.BlockHeader, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", nil, nil, err
	}
	if len(raw)%lbrychain.HeaderSize != 0 {
		return "", nil, nil, fmt.Errorf("%s is %d bytes, not a multiple of %d",
			path, len(raw), lbrychain.HeaderSize)
	}

	h := sha256.New()
	h.Write([]byte(headerDomain))
	count := len(raw) / lbrychain.HeaderSize
	out := make([]HeaderRecord, 0, count)
	parsed := make([]*wire.BlockHeader, 0, count)
	var prevHash string

	for i := 0; i < count; i++ {
		bytes := raw[i*lbrychain.HeaderSize : (i+1)*lbrychain.HeaderSize]
		height := from + int64(i)
		hdr, err := lbrychain.ParseHeader(bytes)
		if err != nil {
			return "", nil, nil, fmt.Errorf("height %d: %w", height, err)
		}
		hash := hdr.BlockHash().String()
		if i > 0 && hdr.PrevBlock.String() != prevHash {
			return "", nil, nil, fmt.Errorf("height %d: prev hash %s does not link to %s",
				height, hdr.PrevBlock.String(), prevHash)
		}
		prevHash = hash

		rec := HeaderRecord{
			Height:     height,
			Hash:       hash,
			PrevHash:   hdr.PrevBlock.String(),
			MerkleRoot: hdr.MerkleRoot.String(),
			Raw:        append([]byte(nil), bytes...),
		}

		h.Write(bytes)
		out = append(out, rec)
		parsed = append(parsed, hdr)
	}
	return hex.EncodeToString(h.Sum(nil)), out, parsed, nil
}

func verifyEvents(path string, from, to int64) (string, []chain.Event, error) {
	h := sha256.New()
	h.Write([]byte(eventDomain))
	var out []chain.Event
	err := forEachLine(path, func(line []byte) error {
		var ev chain.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return fmt.Errorf("event line %d: %w", len(out), err)
		}
		if ev.Height < from || ev.Height > to {
			return fmt.Errorf("event line %d: height %d outside %d..%d", len(out), ev.Height, from, to)
		}
		if len(out) > 0 && ev.Height < out[len(out)-1].Height {
			return fmt.Errorf("event line %d: height %d after %d", len(out), ev.Height, out[len(out)-1].Height)
		}
		h.Write(line)
		h.Write([]byte{'\n'})
		out = append(out, ev)
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), out, nil
}

// verifyValues walks the length-prefixed records in values.bin and checks the
// file against the manifest: every record must fit inside the file, the record
// count must match, and the root over the exact bytes must match. Structure is
// checked before the root so a truncated file reports where it broke.
func verifyValues(path string, m *Manifest) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	count := 0
	for off := 0; off < len(raw); {
		if len(raw)-off < 4 {
			return fmt.Errorf("%s: %d trailing bytes without a length prefix", path, len(raw)-off)
		}
		n := int(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
		if n > len(raw)-off {
			return fmt.Errorf("%s: record %d claims %d bytes, %d remain", path, count, n, len(raw)-off)
		}
		off += n
		count++
	}
	if count != m.ValueCount {
		return fmt.Errorf("value records %d, manifest says %d", count, m.ValueCount)
	}
	h := sha256.New()
	h.Write([]byte(valueDomain))
	h.Write(raw)
	if root := hex.EncodeToString(h.Sum(nil)); root != m.ValueRoot {
		return fmt.Errorf("value root %s, manifest says %s", root, m.ValueRoot)
	}
	return nil
}

func forEachLine(path string, fn func([]byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReader(f)
	for n := 0; ; n++ {
		line, err := r.ReadBytes('\n')
		if err == io.EOF {
			if len(bytes.TrimSpace(line)) != 0 {
				return fmt.Errorf("%s line %d: missing trailing newline", path, n)
			}
			return nil
		}
		if err != nil {
			return err
		}
		line = bytes.TrimSuffix(line, []byte{'\n'})
		if len(bytes.TrimSpace(line)) == 0 {
			return fmt.Errorf("%s line %d: empty line", path, n)
		}
		if err := fn(line); err != nil {
			return err
		}
	}
}
