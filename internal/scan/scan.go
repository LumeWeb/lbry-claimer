// Package scan turns a raw block range into the smallest useful archive:
// canonical claim events plus the headers they came from.
package scan

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"github.com/lbryio/lbcd/wire"
	"golang.org/x/sync/errgroup"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
	"go.lumeweb.com/lbry-claimer/internal/source"
	lbrychain "go.lumeweb.com/liblbry/chain"
)

const (
	// Format is bumped whenever the on-disk shape of an artifact changes.
	// Nothing has been published, so this is the first version. Bumping it
	// invalidates every range already written, which is free now and expensive
	// once the archive is distributed.
	Format = "lbry-index/1"
	// headerDomain, eventDomain, txidDomain, and valueDomain are hashed in
	// front of the bytes each root covers, so no root can be mistaken for
	// another and none can be reinterpreted as describing something else.
	headerDomain = "lbry-index/headers/1\n"
	eventDomain  = "lbry-index/events/1\n"
	txidDomain   = "lbry-index/txids/1\n"
	valueDomain  = "lbry-index/values/1\n"
	manifestName = "manifest.json"
	headersName  = "headers.bin"
	eventsName   = "events.jsonl"
	txidsName    = "txids.jsonl"
	valuesName   = "values.bin"
)

// RangeManifestPath returns the path of a range's manifest. Callers outside
// scan must not build this name by hand.
func RangeManifestPath(dir string) string { return filepath.Join(dir, manifestName) }

// IsRangeManifest reports whether name is the range manifest file.
func IsRangeManifest(name string) bool { return name == manifestName }

// HeaderRecord is the in-memory form of a block header. Only the fields that
// something reads are kept: Height keys the header map, Hash and PrevHash link
// the range and bind the manifest, and MerkleRoot is what the block's recorded
// transaction IDs are checked against. The rest -- claimtrie root, timestamp, bits -- were
// written and never read; a reader that needs them parses Raw.
type HeaderRecord struct {
	Height     int64
	Hash       string
	PrevHash   string
	MerkleRoot string
	Raw        []byte // the 112-byte header
}

// RawHeader returns the serialized header, checked for length.
func (h HeaderRecord) RawHeader() ([]byte, error) {
	if len(h.Raw) != lbrychain.HeaderSize {
		return nil, fmt.Errorf("height %d: header is %d bytes, want %d",
			h.Height, len(h.Raw), lbrychain.HeaderSize)
	}
	return h.Raw, nil
}

type Result struct {
	From       int64
	To         int64
	Headers    []HeaderRecord
	Events     []chain.Event
	TxIDBlocks []BlockTxIDs
}

type Manifest struct {
	Format      string `json:"format"`
	From        int64  `json:"from"`
	To          int64  `json:"to"`
	PrevHash    string `json:"prev_hash"` // hash of block From-1, empty when From is 0
	TipHash     string `json:"tip_hash"`
	HeaderCount int    `json:"header_count"`
	HeaderRoot  string `json:"header_root"`
	EventCount  int    `json:"event_count"`
	EventRoot   string `json:"event_root"`
	TxIDRoot    string `json:"txid_root"`   // root over the exact txids.jsonl lines
	ValueCount  int    `json:"value_count"` // records in values.bin, one per event that carries a value
	ValueRoot   string `json:"value_root"`  // root over the exact values.bin bytes; empty when none were stored
}

type Scanner struct {
	src source.BlockSource
	// spends is the claim-outpoint state shared by every Scan call on this
	// scanner: claim outputs accumulate and spends consume them, so state
	// carries across ranges. Seed replays verified coverage into it; a scan
	// that fails mid-range is re-seeded by the caller before the retry.
	spends *claim.SpendIndex
	// OnBlock, when set, receives every block's parsed transactions as the
	// range is scanned, after its header links check out. The daemon uses it to
	// feed the claim trie without re-parsing; a non-nil error fails the range.
	OnBlock func(height int64, txs []*wire.MsgTx) error
	// FetchConcurrency bounds how many block fetches are in flight at once.
	// Zero or one means serial. Extraction and the spend index stay ordered by
	// height regardless, so only the network fetches overlap.
	FetchConcurrency int
}

func New(src source.BlockSource) *Scanner { return &Scanner{src: src, spends: claim.NewSpendIndex()} }

// Seed replays claim events from earlier coverage into the spend index. The
// index persists across Scan calls, so a spend of a claim created in an
// earlier range resolves; without seeding, such a spend produces no event at
// all, which is why mid-history starts are refused. Replay is idempotent:
// running it again leaves the same state, so the daemon re-seeds after a
// failed range to restore what the attempt consumed before retrying it.
func (s *Scanner) Seed(events []chain.Event) { s.spends.Restore(events) }

// Scan fetches [from, to] with bounded concurrency and applies it in order.
// Fetches run in flight together; extraction, the header link check, and the
// spend index stay strictly ordered by height, so validation never depends on
// arrival order. The spend index is shared across calls, so a scanner must not
// be scanned concurrently.
func (s *Scanner) Scan(ctx context.Context, from, to int64) (*Result, error) {
	if from < 0 || to < from {
		return nil, fmt.Errorf("scan range: from=%d to=%d", from, to)
	}
	res := &Result{From: from, To: to}
	count := int(to-from) + 1
	window := s.fetchConcurrency()

	// Fetch and apply run window by window: a window holds at most `window`
	// raw blocks in memory, so peak memory does not grow with scan depth. The
	// windows themselves are height-ordered, so the spend index and the header
	// link check still see ascending heights.
	for off := 0; off < count; off += window {
		end := off + window
		if end > count {
			end = count
		}
		raws := make([][]byte, end-off)
		hashes := make([]string, end-off)
		g, ctx := errgroup.WithContext(ctx)
		g.SetLimit(window)
		for i := off; i < end; i++ {
			height := from + int64(i)
			i := i
			g.Go(func() error {
				raw, hash, err := s.src.RawBlockAt(ctx, height)
				if err != nil {
					return fmt.Errorf("block %d: %w", height, err)
				}
				raws[i-off], hashes[i-off] = raw, hash
				return nil
			})
		}
		if err := g.Wait(); err != nil {
			return nil, err
		}
		for i := off; i < end; i++ {
			height := from + int64(i)
			info, txs, err := chain.ExtractBlock(height, raws[i-off], hashes[i-off])
			if err != nil {
				return nil, fmt.Errorf("block %d: %w", height, err)
			}
			if info.Height != height {
				return nil, fmt.Errorf("block %d: extracted height %d", height, info.Height)
			}
			if len(res.Headers) > 0 && info.PrevHash != res.Headers[len(res.Headers)-1].Hash {
				return nil, fmt.Errorf("block %d: prev hash %s does not link to %s", height, info.PrevHash, res.Headers[len(res.Headers)-1].Hash)
			}
			res.Headers = append(res.Headers, HeaderRecord{
				Height:     info.Height,
				Hash:       info.Hash,
				PrevHash:   info.PrevHash,
				MerkleRoot: info.MerkleRoot,
				// Copy: info.Header points into the raw block buffer.
				Raw: append([]byte(nil), info.Header[:]...),
			})
			events := s.spends.ProcessBlock(info)
			res.Events = append(res.Events, events...)
			txids, err := buildBlockTxIDs(height, raws[i-off], events)
			if err != nil {
				return nil, err
			}
			if txids != nil {
				res.TxIDBlocks = append(res.TxIDBlocks, *txids)
			}
			if s.OnBlock != nil {
				if err := s.OnBlock(height, txs); err != nil {
					return nil, fmt.Errorf("block %d: %w", height, err)
				}
			}
		}
	}
	if err := claim.CheckSpendEvents(res.Events); err != nil {
		return nil, err
	}
	return res, nil
}

// fetchConcurrency returns the bound on in-flight fetches, at least one.
func (s *Scanner) fetchConcurrency() int {
	if s.FetchConcurrency > 1 {
		return s.FetchConcurrency
	}
	return 1
}

// PrevHash is the hash of the block before the range, taken from the first
// header. It is empty for an empty range. The manifest stores it so a chain walk
// can link ranges without parsing every header file.
func (r *Result) PrevHash() string {
	if len(r.Headers) == 0 {
		return ""
	}
	return r.Headers[0].PrevHash
}

func (r *Result) TipHash() string {
	if len(r.Headers) == 0 {
		return ""
	}
	return r.Headers[len(r.Headers)-1].Hash
}

// Write emits the range artifacts and commits the manifest last.
//
// Headers go down as a flat run of 112-byte records. The JSON form cost 611
// bytes per header against 112 raw, and every field it carried is derivable
// from those bytes, so the encoding bought nothing but size. Across the whole
// chain that is 1.37 GB of JSON where 252 MB of raw bytes say the same thing.
func Write(dir string, r *Result) (*Manifest, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	headerRoot, err := writeHeaders(filepath.Join(dir, headersName), r.Headers)
	if err != nil {
		return nil, err
	}
	eventRoot, err := writeEvents(filepath.Join(dir, eventsName), r.Events)
	if err != nil {
		return nil, err
	}
	txidRoot, err := writeTxIDs(filepath.Join(dir, txidsName), r.TxIDBlocks)
	if err != nil {
		return nil, err
	}
	valueCount, valueRoot, err := writeValues(filepath.Join(dir, valuesName), r.Events)
	if err != nil {
		return nil, err
	}
	m := &Manifest{
		Format:      Format,
		From:        r.From,
		To:          r.To,
		PrevHash:    r.PrevHash(),
		TipHash:     r.TipHash(),
		HeaderCount: len(r.Headers),
		HeaderRoot:  headerRoot,
		EventCount:  len(r.Events),
		EventRoot:   eventRoot,
		TxIDRoot:    txidRoot,
		ValueCount:  valueCount,
		ValueRoot:   valueRoot,
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if err := writeAtomic(filepath.Join(dir, manifestName), raw); err != nil {
		return nil, err
	}
	return m, nil
}

// writeHeaders stores the raw 112-byte header for each height, in order, and
// returns the root over those bytes. Position i in the file is height From+i;
// the manifest carries From and HeaderCount, so no height needs storing.
func writeHeaders(path string, headers []HeaderRecord) (string, error) {
	h := sha256.New()
	h.Write([]byte(headerDomain))
	buf := make([]byte, 0, len(headers)*lbrychain.HeaderSize)
	for _, rec := range headers {
		raw, err := rec.RawHeader()
		if err != nil {
			return "", err
		}
		h.Write(raw)
		buf = append(buf, raw...)
	}
	if err := writeAtomic(path, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// writeTxIDs stores one record per block that carries claim events and
// returns the root over the exact lines, the same pattern the event file uses.
func writeTxIDs(path string, blocks []BlockTxIDs) (string, error) {
	h := sha256.New()
	h.Write([]byte(txidDomain))
	var buf []byte
	for _, rec := range blocks {
		line, err := json.Marshal(rec)
		if err != nil {
			return "", err
		}
		h.Write(line)
		h.Write([]byte{'\n'})
		buf = append(buf, line...)
		buf = append(buf, '\n')
	}
	if err := writeAtomic(path, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeEvents(path string, events []chain.Event) (string, error) {
	h := sha256.New()
	h.Write([]byte(eventDomain))
	var buf []byte
	for _, ev := range events {
		line, err := json.Marshal(ev)
		if err != nil {
			return "", err
		}
		h.Write(line)
		h.Write([]byte{'\n'})
		buf = append(buf, line...)
		buf = append(buf, '\n')
	}
	if err := writeAtomic(path, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// writeValues stores the raw claim value of every event that carries one, in
// event order, as records of a 4-byte little-endian length followed by the
// bytes, and returns the record count and the root over the exact file bytes.
// A reader can recompute any record's offset from the value_len fields in
// events.jsonl alone -- the offset of record k is the sum of 4+value_len over
// the valued events before it -- so no offset index is stored. Ranges with no
// valued events store nothing and report an empty root, which is also how a
// manifest written before values existed reads.
func writeValues(path string, events []chain.Event) (int, string, error) {
	var buf []byte
	count := 0
	for _, ev := range events {
		if len(ev.Value) == 0 {
			continue
		}
		if uint64(len(ev.Value)) > math.MaxUint32 {
			return 0, "", fmt.Errorf("value of %d bytes exceeds the u32 length prefix", len(ev.Value))
		}
		var prefix [4]byte
		binary.LittleEndian.PutUint32(prefix[:], uint32(len(ev.Value)))
		buf = append(buf, prefix[:]...)
		buf = append(buf, ev.Value...)
		count++
	}
	if count == 0 {
		return 0, "", nil
	}
	h := sha256.New()
	h.Write([]byte(valueDomain))
	h.Write(buf)
	if err := writeAtomic(path, buf); err != nil {
		return 0, "", err
	}
	return count, hex.EncodeToString(h.Sum(nil)), nil
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
