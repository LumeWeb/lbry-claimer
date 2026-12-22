package targets

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHTTPHandlerServesMirroredFiles(t *testing.T) {
	store := testStore(t)
	dest := t.TempDir()
	target := NewHTTP("http-0", store, dest, "127.0.0.1:0")
	if err := target.Setup(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	batch := testBatch(store)
	objects, err := target.Plan(batch)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := OpenLedger(filepath.Join(t.TempDir(), "shipped.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Ship(context.Background(), batch, objects, ledger); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(target.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/00000000-00000099/trie/token-shards/00008.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join(store, "00000000-00000099", "trie", "token-shards", "00008.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != string(want) {
		t.Fatalf("served bytes differ: %q vs %q", body, want)
	}

	missing, err := http.Get(srv.URL + "/00000000-00000099/absent.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = missing.Body.Close() }()
	if missing.StatusCode != http.StatusNotFound {
		t.Fatalf("missing file status = %d", missing.StatusCode)
	}
}

// TestHTTPMirrorLinksIntoStore asserts the mirror holds links to the store's
// committed files rather than copies, and that the server serves those bytes.
func TestHTTPMirrorLinksIntoStore(t *testing.T) {
	store := testStore(t)
	dest := t.TempDir()
	target := NewHTTP("http-0", store, dest, "127.0.0.1:0")
	if err := target.Setup(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	batch := testBatch(store)
	objects, err := target.Plan(batch)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := OpenLedger(filepath.Join(t.TempDir(), "shipped.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Ship(context.Background(), batch, objects, ledger); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dest, "00000000-00000099/values.bin")
	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("mirror entry is not a symlink: mode %v", fi.Mode())
	}
	want, err := filepath.EvalSymlinks(filepath.Join(store, "00000000-00000099/values.bin"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := filepath.EvalSymlinks(link)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("link resolves to %s, want %s", got, want)
	}
	srv := httptest.NewServer(target.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/00000000-00000099/values.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(filepath.Join(store, "00000000-00000099/values.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, stored) {
		t.Fatalf("served %d bytes, stored %d bytes", len(body), len(stored))
	}
}

func TestHTTPServeAnswersThenStopsOnCancel(t *testing.T) {
	store := testStore(t)
	dest := t.TempDir()
	// An ephemeral port keeps the test independent of anything else on the host.
	target := NewHTTP("http-0", store, dest, "127.0.0.1:0")
	if err := target.Setup(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	base := "http://" + target.ln.Addr().String()
	batch := testBatch(store)
	objects, err := target.Plan(batch)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := OpenLedger(filepath.Join(t.TempDir(), "shipped.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Ship(context.Background(), batch, objects, ledger); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- target.Serve(ctx) }()

	var resp *http.Response
	for i := 0; i < 50; i++ {
		resp, err = http.Get(base + "/00000000-00000099/values.bin")
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("server never answered: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not stop on cancel")
	}
}

func TestHTTPSetupRefusesEmptyAddr(t *testing.T) {
	target := NewHTTP("http-0", t.TempDir(), t.TempDir(), "")
	if err := target.Setup(context.Background(), nil); err == nil {
		t.Fatal("expected unconfigured error")
	}
}

func TestHTTPSetupRefusesAddrInUse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:18098")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	target := NewHTTP("http-0", t.TempDir(), t.TempDir(), ln.Addr().String())
	if err := target.Setup(context.Background(), nil); err == nil {
		t.Fatal("expected listen error")
	}
}
