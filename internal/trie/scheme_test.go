package trie

import "testing"

// TestShardSchemeNaming pins the naming scheme and every view key against it:
// the four on-disk names a view uses must be exactly what the scheme spells for
// its key, so a view that passes the wrong key or invents its own shape fails.
func TestShardSchemeNaming(t *testing.T) {
	cases := []struct {
		key                      string
		dirName, manifest, state string
		temp                     string
	}{
		{"winners", "winners-shards", "winners-shards-manifest.json", "winners-shards-state.json", ".claimer-winners-shards-*"},
		{"entities", "entities-shards", "entities-shards-manifest.json", "entities-shards-state.json", ".claimer-entities-shards-*"},
		{"content", "content-shards", "content-shards-manifest.json", "content-shards-state.json", ".claimer-content-shards-*"},
		{"uri", "uri-shards", "uri-shards-manifest.json", "uri-shards-state.json", ".claimer-uri-shards-*"},
		{"channel", "channel-shards", "channel-shards-manifest.json", "channel-shards-state.json", ".claimer-channel-shards-*"},
		{"token", "token-shards", "token-shards-manifest.json", "token-shards-state.json", ".claimer-token-shards-*"},
		{"name", "name-shards", "name-shards-manifest.json", "name-shards-state.json", ".claimer-name-shards-*"},
	}
	byKey := make(map[string]shardScheme, len(cases))
	for _, c := range cases {
		got := newShardScheme(c.key)
		want := shardScheme{dirName: c.dirName, manifestName: c.manifest, stateName: c.state, tempPattern: c.temp}
		if got != want {
			t.Errorf("scheme(%q) = %+v, want %+v", c.key, got, want)
		}
		byKey[c.key] = got
	}
	views := map[string]shardScheme{
		"winners":  winnersShardNames,
		"entities": entityShardNames,
		"content":  contentShardNames,
		"uri":      uriShardNames,
		"channel":  channelShardNames,
		"token":    tokenShardNames,
		"name":     nameShardNames,
	}
	for key, got := range views {
		if got != byKey[key] {
			t.Errorf("view %q names = %+v, want the scheme for %q (%+v)", key, got, key, byKey[key])
		}
	}
}
