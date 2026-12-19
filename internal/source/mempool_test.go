package source

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func newTestMempool(t *testing.T, h http.HandlerFunc, retries int) (*Mempool, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := NewMempool(srv.URL)
	c.HTTP = srv.Client()
	c.Retries = retries
	return c, srv
}

// TestGetRetries500 checks that a server error is retried and eventually
// succeeds.
func TestGetRetries500(t *testing.T) {
	var calls atomic.Int32
	c, _ := newTestMempool(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}, 3)

	body, err := c.get(context.Background(), "/test")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("calls = %d, want 3", got)
	}
}

// TestGetRetries429 checks that rate limiting is retried.
func TestGetRetries429(t *testing.T) {
	var calls atomic.Int32
	c, _ := newTestMempool(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("42"))
	}, 2)

	body, err := c.get(context.Background(), "/test")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "42" {
		t.Fatalf("body = %q", body)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("calls = %d, want 2", got)
	}
}

// TestGetDoesNotRetryClientError checks that a 404 is not retried, because it
// will not fix itself.
func TestGetDoesNotRetryClientError(t *testing.T) {
	var calls atomic.Int32
	c, _ := newTestMempool(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "missing", http.StatusNotFound)
	}, 4)

	if _, err := c.get(context.Background(), "/test"); err == nil {
		t.Fatal("expected error")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls = %d, want 1", got)
	}
}

// TestGetGivesUpAfterAttempts checks that LastErrorOnly surfaces the last
// failure rather than an aggregated one.
func TestGetGivesUpAfterAttempts(t *testing.T) {
	var calls atomic.Int32
	c, _ := newTestMempool(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "always down", http.StatusServiceUnavailable)
	}, 3)

	_, err := c.get(context.Background(), "/test")
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "503") {
		t.Fatalf("error should be the last failure: %v", err)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("calls = %d, want 3", got)
	}
}

// TestBlockHashAtRejectsNonHex checks that a body of the right length but not
// hex is rejected. Without the hex check this body would be pasted into the
// next request path, so a slash or a question mark would rewrite it.
func TestBlockHashAtRejectsNonHex(t *testing.T) {
	// 64 characters, but not hex.
	bad := strings.Repeat("a", 31) + "/../../admin" + strings.Repeat("a", 21)
	if len(bad) != 64 {
		t.Fatalf("test body is %d characters, want 64", len(bad))
	}

	var mu sync.Mutex
	var paths []string
	c, _ := newTestMempool(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		_, _ = w.Write([]byte(bad))
	}, 1)

	if _, err := c.BlockHashAt(context.Background(), 145000); err == nil {
		t.Fatal("expected an error for a non-hex block hash")
	} else if !strings.Contains(err.Error(), "unexpected block hash") {
		t.Fatalf("unexpected error: %v", err)
	}
	// Only the hash lookup ran; the tampered path was never requested.
	mu.Lock()
	got := append([]string(nil), paths...)
	mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("paths = %v, want only the hash lookup", got)
	}
}

// TestGetQuotesErrorBody checks that control characters in a response body do
// not survive into the error string. The error is printed raw to stderr and
// logged, so a body carrying CRLF would otherwise forge extra lines.
func TestGetQuotesErrorBody(t *testing.T) {
	c, _ := newTestMempool(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("first\r\nFAKE LOG LINE"))
	}, 1)

	_, err := c.get(context.Background(), "/test")
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.ContainsAny(err.Error(), "\r\n") {
		t.Fatalf("error contains a raw newline: %q", err.Error())
	}
}

// TestGetTruncatesErrorBody checks that a large error page does not end up whole
// in the error string, because that message is logged on every retry.
func TestGetTruncatesErrorBody(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	c, _ := newTestMempool(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, big, http.StatusInternalServerError)
	}, 1)

	_, err := c.get(context.Background(), "/test")
	if err == nil {
		t.Fatal("expected an error")
	}
	if len(err.Error()) > 512 {
		t.Fatalf("error is %d bytes, want a truncated message", len(err.Error()))
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("error should name the status: %v", err)
	}
}

// countingBody wraps a response body and counts the bytes read from it, so a
// test can assert how much of a response the client actually pulled.
type countingBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}

// countingTransport wraps a RoundTripper and counts the response bytes read.
type countingTransport struct {
	base http.RoundTripper
	n    *atomic.Int64
}

func (t *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &countingBody{ReadCloser: resp.Body, n: t.n}
	return resp, nil
}

// TestGetBoundsErrorBodyRead checks that a non-2xx response is not read whole.
// The error message quotes only a short prefix, so the client must read only a
// prefix too; otherwise a megabyte error page is allocated on every retry and
// then thrown away. This is the read bound behind maxErrorBody.
func TestGetBoundsErrorBodyRead(t *testing.T) {
	big := strings.Repeat("x", 1<<20) // a 1 MiB error page
	c, _ := newTestMempool(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(big))
	}, 1)

	var read atomic.Int64
	base := c.HTTP.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	c.HTTP.Transport = &countingTransport{base: base, n: &read}

	if _, err := c.get(context.Background(), "/test"); err == nil {
		t.Fatal("expected an error from a 500 response")
	}
	if got := read.Load(); got > maxErrorBody+1 {
		t.Fatalf("read %d bytes of a 1 MiB error body, want at most %d", got, maxErrorBody+1)
	}
}

func TestTipHeight(t *testing.T) {
	c, _ := newTestMempool(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/blocks/tip/height" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte("145010\n"))
	}, 1)

	n, err := c.TipHeight(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 145010 {
		t.Fatalf("tip = %d", n)
	}
}

// TestTipHeightMalformed checks that a body which is not a number is reported
// as a parse failure rather than silently read as zero.
func TestTipHeightMalformed(t *testing.T) {
	c, _ := newTestMempool(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[]"))
	}, 1)

	_, err := c.TipHeight(context.Background())
	if err == nil {
		t.Fatal("expected a parse error for a non-numeric tip")
	}
	if !strings.Contains(err.Error(), "parse tip height") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestBlockHashAt(t *testing.T) {
	want := strings.Repeat("ab", 32)
	c, _ := newTestMempool(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/block-height/145000" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(want))
	}, 1)

	got, err := c.BlockHashAt(context.Background(), 145000)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("hash = %q", got)
	}
}

// TestBlockHashAtShort checks that a body too short to be a hash is rejected
// instead of being passed on as a block identifier.
func TestBlockHashAtShort(t *testing.T) {
	c, _ := newTestMempool(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("deadbeef"))
	}, 1)

	_, err := c.BlockHashAt(context.Background(), 145000)
	if err == nil {
		t.Fatal("expected an error for a short block hash")
	}
	if !strings.Contains(err.Error(), "unexpected block hash") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestRawBlockAt walks both endpoints so the hash lookup and the raw fetch are
// covered together.
func TestRawBlockAt(t *testing.T) {
	hash := strings.Repeat("cd", 32)
	var mu sync.Mutex
	var paths []string
	c, _ := newTestMempool(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/api/block-height/7":
			_, _ = w.Write([]byte(hash))
		case "/api/block/" + hash + "/raw":
			_, _ = w.Write([]byte("rawblock"))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}, 1)

	raw, gotHash, err := c.RawBlockAt(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	if gotHash != hash {
		t.Fatalf("hash = %q", gotHash)
	}
	if string(raw) != "rawblock" {
		t.Fatalf("raw = %q", raw)
	}
	mu.Lock()
	got := append([]string(nil), paths...)
	mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("paths = %v", got)
	}
}

// TestUserAgent checks that the browser-like user agent is sent, because the
// origin sits behind Cloudflare and rejects default non-browser agents.
func TestUserAgent(t *testing.T) {
	var got string
	c, _ := newTestMempool(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("User-Agent")
		_, _ = w.Write([]byte("1"))
	}, 1)

	if _, err := c.TipHeight(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "lbry-index") {
		t.Fatalf("user agent = %q", got)
	}
}
