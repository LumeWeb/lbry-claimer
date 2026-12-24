package trie

import (
	"encoding/json"
	"fmt"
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
// The manifest is read first and must agree with this writer's format and bit
// count: a directory holding files of another layout would otherwise decode to
// zero rows without error, and a loaded set that empty would let the next commit
// prune slots it never saw.
func allSlotRows[T any](v shardView) ([]T, error) {
	md, err := os.ReadFile(v.manifest)
	if err != nil {
		return nil, err
	}
	var m ShardManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return nil, fmt.Errorf("decode %s shards manifest: %w", v.viewName, err)
	}
	if m.Format != v.format || m.Bits != v.bits {
		return nil, fmt.Errorf("%s shards manifest format %q bits %d, want %q with %d bits",
			v.viewName, m.Format, m.Bits, v.format, v.bits)
	}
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
		// Only files this layout's slot naming produces are read; a leftover from
		// another width, a temporary file, or anything planted is never decoded.
		if _, ok := parseShardFileName(name, v.bits); !ok {
			continue
		}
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
	md, err := os.ReadFile(NameShardsManifestPath(dir))
	if err != nil {
		return nil, err
	}
	var m NameShardsManifest
	if err := json.Unmarshal(md, &m); err != nil {
		return nil, fmt.Errorf("decode name shards manifest: %w", err)
	}
	if m.Format != NameShardsFormat {
		return nil, fmt.Errorf("name shards manifest format %q, want %q", m.Format, NameShardsFormat)
	}

	s := NewNameShardSet()
	// Every chunk the manifest records must be present and readable. A missing or
	// unreadable chunk fails the load rather than seeding a silently incomplete
	// directory; files that are not chunk names (state, temporaries) are left alone
	// the way the writer leaves them. Rows accumulate into one fold: Add re-sorts
	// the whole set per call, so per-chunk calls would re-sort millions of rows once
	// per chunk.
	var rows []NamePointer
	for i := 0; i < m.Chunks; i++ {
		name := nameChunkFileName(i)
		data, err := os.ReadFile(filepath.Join(v.shardDir, name))
		if err != nil {
			return nil, fmt.Errorf("read name chunk %s: %w", name, err)
		}
		got, err := readSlotRows[NamePointer](v, name, data)
		if err != nil {
			return nil, err
		}
		rows = append(rows, got...)
	}
	s.Add(rows)
	return s, nil
}
