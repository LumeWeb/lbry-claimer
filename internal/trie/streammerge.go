package trie

import (
	"bufio"
	"bytes"
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
)

// mergeFanIn bounds how many slot files one merge pass keeps open at once. A
// layout with more occupied slots than this merges bottom-up through temporary
// plain-JSONL files in the shard directory, removed after the write, so a
// whole-view stream never holds more than mergeFanIn decoded runs plus its own
// output. Rows flow one at a time; memory stays bounded by the run width, not
// by the number of slots or the size of the view.
const mergeFanIn = 64

// rowReader is one sorted run in a merge: rows arrive lazily, one decoded row
// at a time, so no caller holds a whole slot -- let alone a whole view -- in
// memory while emitting them.
type rowReader[T any] interface {
	next() (T, bool, error)
	close() error
}

// slotStream reads one shard slot file lazily and verifies its body against the
// self-descriptor header at end of stream: every decoded row is counted, and at
// EOF the count must match the header and the body must hash to the sha256 it
// records. A tampered or truncated slot fails loudly instead of leaking partial
// rows into an output; a verification failure is reported as
// ErrShardStateUnusable so callers fall back to a full rewrite.
type slotStream[T any] struct {
	v     shardView
	file  string
	f     *os.File
	dec   *json.Decoder
	hsh   hash.Hash
	h     slotHeader
	count int
	done  bool
}

func openSlotStream[T any](v shardView, path string) (*slotStream[T], error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s shard %s: %v", ErrShardStateUnusable, v.noun, filepath.Base(path), err)
	}
	br := bufio.NewReader(f)
	headerLine, hdrErr := br.ReadBytes('\n')
	if hdrErr != nil && !errors.Is(hdrErr, io.EOF) {
		_ = f.Close()
		return nil, fmt.Errorf("read %s shard %s header: %w", v.noun, filepath.Base(path), hdrErr)
	}
	if len(headerLine) == 0 || (hdrErr != nil && len(bytes.TrimSuffix(headerLine, []byte{'\n'})) == 0) {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s shard %s has no self-descriptor line", ErrShardStateUnusable, v.noun, filepath.Base(path))
	}
	var h slotHeader
	if err := json.Unmarshal(bytes.TrimSuffix(headerLine, []byte{'\n'}), &h); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("decode %s shard %s header: %w", v.noun, filepath.Base(path), err)
	}
	hsh := sha256.New()
	return &slotStream[T]{v: v, file: filepath.Base(path), f: f, dec: json.NewDecoder(io.TeeReader(br, hsh)), hsh: hsh, h: h}, nil
}

func (s *slotStream[T]) next() (T, bool, error) {
	var zero T
	if s.done {
		return zero, false, nil
	}
	var row T
	if err := s.dec.Decode(&row); err != nil {
		if !errors.Is(err, io.EOF) {
			return zero, false, fmt.Errorf("decode %s %s row %d: %w", s.v.noun, s.file, s.count, err)
		}
		s.done = true
		if s.count != s.h.Count {
			return zero, false, fmt.Errorf("%s shard %s holds %d rows, its header says %d", s.v.noun, s.file, s.count, s.h.Count)
		}
		if got := hex.EncodeToString(s.hsh.Sum(nil)); got != s.h.SHA256 {
			return zero, false, fmt.Errorf("%w: %s shard %s hashes to %s, its header says %s", ErrShardStateUnusable, s.v.noun, s.file, got, s.h.SHA256)
		}
		return zero, false, nil
	}
	s.count++
	return row, true, nil
}

func (s *slotStream[T]) close() error { return s.f.Close() }

// plainStream reads a temporary merge file: plain JSONL lines with no header,
// written by this package's own fan-in passes and removed afterwards. It holds
// no verification state because the bytes never leave the process between
// write and read.
type plainStream[T any] struct {
	f    *os.File
	dec  *json.Decoder
	done bool
}

func openPlainStream[T any](path string) (*plainStream[T], error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return &plainStream[T]{f: f, dec: json.NewDecoder(bufio.NewReader(f))}, nil
}

func (s *plainStream[T]) next() (T, bool, error) {
	var zero T
	if s.done {
		return zero, false, nil
	}
	var row T
	if err := s.dec.Decode(&row); err != nil {
		if !errors.Is(err, io.EOF) {
			return zero, false, fmt.Errorf("decode merge temp row: %w", err)
		}
		s.done = true
		return zero, false, nil
	}
	return row, true, nil
}

func (s *plainStream[T]) close() error { return s.f.Close() }

// openRunReaders opens one merge run per path: a file that parses as this
// layout's slot naming is verified as a shard file; anything else (a fan-in
// temporary) reads as plain JSONL.
func openRunReaders[T any](v shardView, paths []string) ([]rowReader[T], error) {
	readers := make([]rowReader[T], 0, len(paths))
	fail := func(err error) ([]rowReader[T], error) {
		for _, r := range readers {
			_ = r.close()
		}
		return nil, err
	}
	for _, p := range paths {
		var r rowReader[T]
		var err error
		if _, ok := parseShardFileName(filepath.Base(p), v.bits); ok {
			r, err = openSlotStream[T](v, p)
		} else {
			r, err = openPlainStream[T](p)
		}
		if err != nil {
			return fail(err)
		}
		readers = append(readers, r)
	}
	return readers, nil
}

type mergeItem[T any] struct {
	row T
	run int
}

// mergeHeap is the k-way merge's front: the smallest row first, ties broken by
// run index so a merge over the same runs emits the same bytes every time.
type mergeHeap[T any] struct {
	items []mergeItem[T]
	less  func(a, b T) bool
}

func (h *mergeHeap[T]) Len() int { return len(h.items) }
func (h *mergeHeap[T]) Less(i, j int) bool {
	a, b := h.items[i], h.items[j]
	if h.less(a.row, b.row) {
		return true
	}
	if h.less(b.row, a.row) {
		return false
	}
	return a.run < b.run
}
func (h *mergeHeap[T]) Swap(i, j int) { h.items[i], h.items[j] = h.items[j], h.items[i] }
func (h *mergeHeap[T]) Push(x any)    { h.items = append(h.items, x.(mergeItem[T])) }
func (h *mergeHeap[T]) Pop() any {
	last := len(h.items) - 1
	out := h.items[last]
	h.items = h.items[:last]
	return out
}

// mergeReaders merges every run into one stream ordered by less and emits each
// row exactly once. It holds one decoded row per run plus the heap, so its
// memory is bounded by the run width, never by the rows themselves.
func mergeReaders[T any](readers []rowReader[T], less func(a, b T) bool, emit func(row T) error) error {
	h := &mergeHeap[T]{less: less}
	for i, r := range readers {
		row, ok, err := r.next()
		if err != nil {
			return err
		}
		if ok {
			h.items = append(h.items, mergeItem[T]{row: row, run: i})
		}
	}
	heap.Init(h)
	for h.Len() > 0 {
		item := h.items[0]
		if err := emit(item.row); err != nil {
			return err
		}
		row, ok, err := readers[item.run].next()
		if err != nil {
			return err
		}
		if ok {
			h.items[0] = mergeItem[T]{row: row, run: item.run}
			heap.Fix(h, 0)
		} else {
			heap.Pop(h)
		}
	}
	return nil
}

// streamMergeSlots merges the occupied slot files of v into one stream ordered
// by less and emits each row. Occupied names the slots to merge, ascending. At
// most mergeFanIn runs stay open at once; more occupied slots than that merge
// bottom-up through temporary files in the shard directory, removed after the
// merge. Every slot file is verified against its own header before its rows are
// trusted; a failure is reported as ErrShardStateUnusable. No empty-slot case:
// callers pass only occupied slots.
func streamMergeSlots[T any](v shardView, occupied []int, less func(a, b T) bool, emit func(row T) error) error {
	if len(occupied) == 0 {
		return nil
	}
	paths := make([]string, len(occupied))
	for i, slot := range occupied {
		paths[i] = filepath.Join(v.shardDir, shardFileName(v.bits, slot))
	}

	temps := make([]string, 0)
	defer func() {
		for _, t := range temps {
			_ = os.Remove(t)
		}
	}()

	cur := paths
	for len(cur) > mergeFanIn {
		next := make([]string, 0, (len(cur)+mergeFanIn-1)/mergeFanIn)
		for i := 0; i < len(cur); i += mergeFanIn {
			end := min(i+mergeFanIn, len(cur))
			grp := cur[i:end]
			if end-i == 1 {
				next = append(next, grp[0])
				continue
			}
			readers, err := openRunReaders[T](v, grp)
			if err != nil {
				return err
			}
			tmp, err := os.CreateTemp(v.shardDir, ".claimer-merge-*")
			if err != nil {
				closeReaders(readers)
				return err
			}
			temps = append(temps, tmp.Name())
			w := bufio.NewWriter(tmp)
			err = mergeReaders(readers, less, func(row T) error {
				line, merr := json.Marshal(row)
				if merr != nil {
					return fmt.Errorf("marshal merge row: %w", merr)
				}
				if _, werr := w.Write(line); werr != nil {
					return werr
				}
				_, werr := w.WriteString("\n")
				return werr
			})
			if ferr := w.Flush(); err == nil {
				err = ferr
			}
			if cerr := tmp.Close(); err == nil {
				err = cerr
			}
			closeReaders(readers)
			if err != nil {
				return err
			}
			next = append(next, tmp.Name())
		}
		cur = next
	}

	readers, err := openRunReaders[T](v, cur)
	if err != nil {
		return err
	}
	defer closeReaders(readers)
	return mergeReaders(readers, less, emit)
}

func closeReaders[T any](readers []rowReader[T]) {
	for _, r := range readers {
		_ = r.close()
	}
}
