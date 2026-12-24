package trie

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// dirFilesHash returns every file under dir keyed by its path relative to dir,
// so two trees can be compared byte for byte.
func dirFilesHash(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		out[rel] = data
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func assertSameTree(t *testing.T, a, b map[string][]byte) {
	t.Helper()
	if len(a) != len(b) {
		t.Fatalf("file count: replay tree has %d files, loaded tree has %d", len(a), len(b))
	}
	for name, want := range a {
		got, ok := b[name]
		if !ok {
			t.Fatalf("loaded tree missing %s", name)
		}
		if string(got) != string(want) {
			t.Errorf("%s differs between replay and loaded trees", name)
		}
	}
}

// TestLoadersRewriteIdenticalToReplay pins the invariant path A depends on: a
// set reconstructed from committed shard state, written again, produces exactly
// the bytes a replayed set writes. Resumed runs therefore cannot drift from
// uninterrupted ones at the file level.
func TestLoadersRewriteIdenticalToReplay(t *testing.T) {
	contentRows := []ContentPointer{
		{Kind: "claim", Hash: "aa", Name: "n1", ClaimID: "c1"},
		{Kind: "claim", Hash: "bb", Name: "n2", ClaimID: "c2"},
	}
	uriRows := []UriPointer{
		{URI: "https://x.example/a", Name: "n1", ClaimID: "c1"},
		{URI: "lbry://b", Name: "n2", ClaimID: "c2"},
	}
	tokenRows := []TokenPointer{
		{Token: "alpha", Name: "n1", ClaimID: "c1", Height: 5},
		{Token: "alpha", Name: "n2", ClaimID: "c2", Height: 7},
		{Token: "beta", Name: "n1", ClaimID: "c1", Height: 6},
	}
	channelRows := []ChannelPointer{
		{Channel: "ch1", ClaimID: "c1", Name: "n1", Height: 5},
		{Channel: "ch2", ClaimID: "c2", Name: "n2", Height: 7},
	}
	nameRows := []NamePointer{
		{Name: "alpha", ClaimID: "c1", Height: 5},
		{Name: "beta", ClaimID: "c2", Height: 6},
		{Name: "alpha", ClaimID: "c3", Height: 8},
	}

	t.Run("content", func(t *testing.T) {
		replay := NewContentShardSet()
		replay.Add(contentRows)
		dirA := t.TempDir()
		if _, err := replay.Write(dirA, 8, 8, "hash"); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadContentShards(dirA)
		if err != nil {
			t.Fatal(err)
		}
		dirB := t.TempDir()
		if _, err := loaded.Write(dirB, 8, 8, "hash"); err != nil {
			t.Fatal(err)
		}
		assertSameTree(t, dirFilesHash(t, dirA), dirFilesHash(t, dirB))
	})

	t.Run("uri", func(t *testing.T) {
		replay := NewUriShardSet()
		replay.Add(uriRows)
		dirA := t.TempDir()
		if _, err := replay.Write(dirA, 8, 8, "hash"); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadUriShards(dirA)
		if err != nil {
			t.Fatal(err)
		}
		dirB := t.TempDir()
		if _, err := loaded.Write(dirB, 8, 8, "hash"); err != nil {
			t.Fatal(err)
		}
		assertSameTree(t, dirFilesHash(t, dirA), dirFilesHash(t, dirB))
	})

	t.Run("token", func(t *testing.T) {
		replay := NewTokenShardSet()
		replay.Add(tokenRows)
		dirA := t.TempDir()
		if _, err := replay.Write(dirA, 8, 8, "hash"); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadTokenShards(dirA)
		if err != nil {
			t.Fatal(err)
		}
		dirB := t.TempDir()
		if _, err := loaded.Write(dirB, 8, 8, "hash"); err != nil {
			t.Fatal(err)
		}
		assertSameTree(t, dirFilesHash(t, dirA), dirFilesHash(t, dirB))
	})

	t.Run("channel", func(t *testing.T) {
		replay := NewChannelShardSet()
		replay.Add(channelRows)
		dirA := t.TempDir()
		if _, err := replay.Write(dirA, 8, 8, "hash"); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadChannelShards(dirA)
		if err != nil {
			t.Fatal(err)
		}
		dirB := t.TempDir()
		if _, err := loaded.Write(dirB, 8, 8, "hash"); err != nil {
			t.Fatal(err)
		}
		assertSameTree(t, dirFilesHash(t, dirA), dirFilesHash(t, dirB))
	})

	t.Run("name", func(t *testing.T) {
		replay := NewNameShardSet()
		replay.Add(nameRows)
		dirA := t.TempDir()
		if _, err := replay.Write(dirA, 8, 8, "hash"); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadNameShards(dirA)
		if err != nil {
			t.Fatal(err)
		}
		dirB := t.TempDir()
		if _, err := loaded.Write(dirB, 8, 8, "hash"); err != nil {
			t.Fatal(err)
		}
		assertSameTree(t, dirFilesHash(t, dirA), dirFilesHash(t, dirB))
	})
}

// TestLoadersIgnoreForeignFiles pins the name filter: files that are not this
// layout's slot names -- wrong width, wrong extension, planted leftovers -- are
// never decoded into a loaded set.
func TestLoadersIgnoreForeignFiles(t *testing.T) {
	rows := []ContentPointer{
		{Kind: "claim", Hash: "aa", Name: "n1", ClaimID: "c1"},
	}

	clean := t.TempDir()
	replay := NewContentShardSet()
	replay.Add(rows)
	if _, err := replay.Write(clean, 8, 8, "hash"); err != nil {
		t.Fatal(err)
	}

	planted := t.TempDir()
	if _, err := replay.Write(planted, 8, 8, "hash"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"foreign.jsonl", "012345.jsonl", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(ContentShardsDir(planted), name), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	loaded, err := LoadContentShards(planted)
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if _, err := loaded.Write(out, 8, 8, "hash"); err != nil {
		t.Fatal(err)
	}
	assertSameTree(t, dirFilesHash(t, clean), dirFilesHash(t, out))
}

// TestLoadNameShardsMissingChunkErrors pins that a chunk the manifest records but
// disk lacks fails the load instead of seeding an incomplete directory.
func TestLoadNameShardsMissingChunkErrors(t *testing.T) {
	rows := []NamePointer{
		{Name: "alpha", ClaimID: "c1", Height: 5},
		{Name: "beta", ClaimID: "c2", Height: 6},
	}
	dir := t.TempDir()
	s := NewNameShardSet()
	s.Add(rows)
	if _, err := s.Write(dir, 8, 8, "hash"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(NameShardsDir(dir), nameChunkFileName(0))); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNameShards(dir); err == nil {
		t.Fatal("load accepted a missing chunk file")
	}
}

// TestLoadersRejectForeignManifestLayout pins that a loader reads the manifest
// first and refuses a layout whose format or bit count disagrees with the writer:
// a directory of other-width slot files must fail the load, not decode to an
// empty set the next commit would prune slots of.
func TestLoadersRejectForeignManifestLayout(t *testing.T) {
	rows := []ContentPointer{
		{Kind: "claim", Hash: "aa", Name: "n1", ClaimID: "c1"},
	}
	dir := t.TempDir()
	s := NewContentShardSet()
	s.Add(rows)
	if _, err := s.Write(dir, 8, 8, "hash"); err != nil {
		t.Fatal(err)
	}

	md, err := os.ReadFile(ContentShardsManifestPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var m ShardManifest
	if err := json.Unmarshal(md, &m); err != nil {
		t.Fatal(err)
	}
	m.Bits++
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ContentShardsManifestPath(dir), out, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadContentShards(dir); err == nil {
		t.Fatal("load accepted a manifest whose bits disagree with the layout")
	}
}
