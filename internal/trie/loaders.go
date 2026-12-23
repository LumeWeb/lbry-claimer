package trie

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Loaders reconstruct the in-memory view sets from durable shard state, so a
// start whose manifests are bound to the checkpoint folds rows it already holds
// on disk instead of replaying coverage. Every slot file passes through
// readSlotRows, which verifies its body against the checksum in its own header,
// so a tampered or partial file fails the load rather than seeding a set with
// wrong rows. Rows enter sets through Add, so a loaded set holds exactly the
// buffers one Add over the same union would produce.

// allSlotRows returns every row in every slot file of the view, in file order.
// Slots are disjoint by key, so file order cannot change how Add folds them.
func allSlotRows[T any](v shardView) ([]T, error) {
	entries, err := os.ReadDir(v.shardDir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	var rows []T
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(v.shardDir, name))
		if err != nil {
			return nil, err
		}
		got, err := readSlotRows[T](v, name, data)
		if err != nil {
			return nil, err
		}
		rows = append(rows, got...)
	}
	return rows, nil
}

// LoadContentShards rebuilds the content view set from its committed slots.
func LoadContentShards(dir string) (*ContentShardSet, error) {
	rows, err := allSlotRows[ContentPointer](contentShardView(dir))
	if err != nil {
		return nil, err
	}
	s := NewContentShardSet()
	s.Add(rows)
	return s, nil
}

// LoadUriShards rebuilds the uri view set from its committed slots.
func LoadUriShards(dir string) (*UriShardSet, error) {
	rows, err := allSlotRows[UriPointer](uriShardView(dir))
	if err != nil {
		return nil, err
	}
	s := NewUriShardSet()
	s.Add(rows)
	return s, nil
}

// LoadTokenShards rebuilds the token view set from its committed slots. Stored
// rows are already capped per token to the newest entries, so the loaded history
// caps future merges exactly as a replayed one would.
func LoadTokenShards(dir string) (*TokenShardSet, error) {
	rows, err := allSlotRows[TokenPointer](tokenShardView(dir))
	if err != nil {
		return nil, err
	}
	s := NewTokenShardSet()
	s.Add(rows)
	return s, nil
}

// LoadChannelShards rebuilds the channel view set from its committed slots. The
// signing keys are not part of the shard state; a caller that verifies new items
// still gathers them from coverage.
func LoadChannelShards(dir string) (*ChannelShardSet, error) {
	rows, err := allSlotRows[ChannelPointer](channelShardView(dir))
	if err != nil {
		return nil, err
	}
	s := NewChannelShardSet()
	s.Add(rows)
	return s, nil
}

// LoadNameShards rebuilds the name directory set from its chunk files in packed
// order. Chunks carry their own header checksums and are read through
// readSlotRows like every other shard file.
func LoadNameShards(dir string) (*NameShardSet, error) {
	v := nameShardView(dir)
	entries, err := os.ReadDir(v.shardDir)
	if err != nil {
		return nil, err
	}
	idx := make(map[int]string)
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		i, ok := parseNameChunkFileName(e.Name())
		if !ok {
			continue
		}
		idx[i] = e.Name()
	}
	order := make([]int, 0, len(idx))
	for i := range idx {
		order = append(order, i)
	}
	sort.Ints(order)

	s := NewNameShardSet()
	for _, i := range order {
		data, err := os.ReadFile(filepath.Join(v.shardDir, idx[i]))
		if err != nil {
			return nil, err
		}
		rows, err := readSlotRows[NamePointer](v, idx[i], data)
		if err != nil {
			return nil, err
		}
		s.Add(rows)
	}
	return s, nil
}
