package scan

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

// RequireStart rejects a scan that begins mid-history with no verified
// predecessor.
//
// The spend index starts empty. A claim created before the range is therefore
// unknown, and a spend of that claim produces no event at all rather than an
// error. Starting at height 1 avoids the problem because no claim exists
// before genesis. Starting higher is allowed only when a verified range ends
// at from-1, which makes the ranges contiguous and lets the daemon carry the
// prior spend state forward.
//
// Fixture sources are test-only and may start anywhere, matching how the
// reference implementation treats them.
func RequireStart(from, prevTo int64, fixture bool) error {
	if from <= 1 || fixture {
		return nil
	}
	if prevTo == from-1 {
		return nil
	}
	return fmt.Errorf("scan from %d requires a verified range ending at %d: claim spend state would be incomplete", from, from-1)
}

// Range is a verified range directory on disk.
type Range struct {
	From     int64
	To       int64
	Dir      string
	Manifest *Manifest
}

// VerifiedRanges lists the range directories under dir whose manifests verify,
// ordered by start height. A directory is left out when its name does not parse
// as a range, when its contents fail verification, or when the manifest range
// disagrees with the name. The last case matters because the chain walk takes
// heights from the name: a directory that lies about its own range would either
// be silently misplaced or break the walk for the wrong reason.
func VerifiedRanges(dir string) ([]Range, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Range
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		var from, to int64
		if _, err := fmt.Sscanf(e.Name(), "%08d-%08d", &from, &to); err != nil {
			continue
		}
		if to < from {
			continue
		}
		path := filepath.Join(dir, e.Name())
		m, err := Verify(path)
		if err != nil {
			continue
		}
		if m.From != from || m.To != to {
			continue
		}
		out = append(out, Range{From: from, To: to, Dir: path, Manifest: m})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].From < out[j].From })
	return out, nil
}

// ReadEvents returns the events recorded in a range directory. The caller is
// expected to have verified the directory first; this re-checks that the
// manifest and the event file agree on the range.
func ReadEvents(dir string) ([]chain.Event, error) {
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
	_, events, err := verifyEvents(filepath.Join(dir, eventsName), m.From, m.To)
	return events, err
}

// FillEventValues sets each event's raw claim value from the range directory's
// values.bin, pairing records with valued events in order. A directory written
// before values existed has no values.bin and is left untouched: its events
// keep empty values, and views built from them carry no content pointers for
// that span until it is rescanned. Each paired record must match the event's
// ValueLen and ValueSHA256 -- the two files disagreeing means corrupt coverage,
// which the caller gets as an error rather than silently wrong bytes. The slice
// is filled in place.
func FillEventValues(dir string, events []chain.Event) error {
	raw, err := os.ReadFile(filepath.Join(dir, valuesName))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	off := 0
	for i := range events {
		if events[i].ValueLen == 0 {
			continue
		}
		if len(raw)-off < 4 {
			return fmt.Errorf("%s: event %d expects a value record, %d bytes remain", dir, i, len(raw)-off)
		}
		n := int(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
		if n != events[i].ValueLen {
			return fmt.Errorf("%s: event %d value length %d, record says %d", dir, i, events[i].ValueLen, n)
		}
		if n > len(raw)-off {
			return fmt.Errorf("%s: record for event %d claims %d bytes, %d remain", dir, i, n, len(raw)-off)
		}
		val := raw[off : off+n]
		off += n
		if h := sha256.Sum256(val); hex.EncodeToString(h[:]) != events[i].ValueSHA256 {
			return fmt.Errorf("%s: event %d value hash does not match its record", dir, i)
		}
		events[i].Value = val
	}
	if off != len(raw) {
		return fmt.Errorf("%s: %d trailing bytes after the last valued event", dir, len(raw)-off)
	}
	return nil
}
