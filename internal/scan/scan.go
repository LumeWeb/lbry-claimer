// Package scan turns a raw block range into the smallest useful archive:
// canonical claim events plus the headers they came from.
package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/lbryio/lbcd/wire"

	"go.lumeweb.com/lbry-claimer/internal/chain"
	"go.lumeweb.com/lbry-claimer/internal/claim"
	"go.lumeweb.com/lbry-claimer/internal/source"
)

const (
	// Format is bumped whenever the on-disk shape of an artifact changes.
	// Nothing has been published, so this is the first version. Bumping it
	// invalidates every range already written, which is free now and expensive
	// once the archive is distributed.
	Format = "lbry-index/1"
	// headerDomain, eventDomain, and txidDomain are hashed in front of the
	// bytes each root covers, so no root can be mistaken for another and none
	// can be reinterpreted as describing something else.
	headerDomain = "lbry-index/headers/1\n"
	eventDomain  = "lbry-index/events/1\n"
	txidDomain   = "lbry-index/txids/1\n"
	manifestName = "manifest.json"
	headersName  = "headers.bin"
	eventsName   = "events.jsonl"
	txidsName    = "txids.jsonl"
)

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
	if len(h.Raw) != chain.HeaderSize {
		return nil, fmt.Errorf("height %d: header is %d bytes, want %d",
			h.Height, len(h.Raw), chain.HeaderSize)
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
	TxIDRoot    string `json:"txid_root"` // root over the exact txids.jsonl lines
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
}

func New(src source.BlockSource) *Scanner { return &Scanner{src: src, spends: claim.NewSpendIndex()} }

// Seed replays claim events from earlier coverage into the spend index. The
// index persists across Scan calls, so a spend of a claim created in an
// earlier range resolves; without seeding, such a spend produces no event at
// all, which is why mid-history starts are refused. Replay is idempotent:
// running it again leaves the same state, so the daemon re-seeds after a
// failed range to restore what the attempt consumed before retrying it.
func (s *Scanner) Seed(events []chain.Event) { s.spends.Restore(events) }

// Scan fetches [from, to] in order. Concurrency is deliberately deferred: the
// first pass is about proving the event stream and its roots, not throughput.
// The spend index is shared across calls, so a scanner must not be scanned
// concurrently.
func (s *Scanner) Scan(ctx context.Context, from, to int64) (*Result, error) {
	if from < 0 || to < from {
		return nil, fmt.Errorf("scan range: from=%d to=%d", from, to)
	}
	res := &Result{From: from, To: to}

	for height := from; height <= to; height++ {
		raw, hash, err := s.src.RawBlockAt(ctx, height)
		if err != nil {
			return nil, fmt.Errorf("block %d: %w", height, err)
		}
		info, txs, err := chain.ExtractBlock(height, raw, hash)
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
		txids, err := buildBlockTxIDs(height, raw, events)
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
	if err := claim.CheckSpendEvents(res.Events); err != nil {
		return nil, err
	}
	return res, nil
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
	buf := make([]byte, 0, len(headers)*chain.HeaderSize)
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
