package targets

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
)

// HTTPTarget is a directory mirror exposed read-only over HTTP. The file driver
// does the shipping into destDir; the http config only wraps that directory with
// a server rooted at it. There is no API and no token: what readers fetch is
// exactly the bytes on disk, laid out as the store lays them out.
type HTTPTarget struct {
	inner *DirTarget
	addr  string
	srv   *http.Server
}

// NewHTTP builds a directory mirror at destDir exposed over HTTP on addr.
func NewHTTP(name, storeDir, destDir, addr string) *HTTPTarget {
	return &HTTPTarget{inner: NewDir(name, storeDir, destDir), addr: addr}
}

// Name identifies the target in logs and its ledger directory.
func (t *HTTPTarget) Name() string { return t.inner.Name() }

// Interactive reports that neither mirror nor server needs a terminal.
func (t *HTTPTarget) Interactive() bool { return false }

// Setup creates the mirror and validates the listen address.
func (t *HTTPTarget) Setup(ctx context.Context, term Terminal) error {
	if strings.TrimSpace(t.addr) == "" {
		return errUnconfigured(t.Name())
	}
	return t.inner.Setup(ctx, term)
}

// Plan mirrors every committed artifact under its store-relative path.
func (t *HTTPTarget) Plan(batch Batch) ([]Object, error) { return t.inner.Plan(batch) }

// Ship writes the mirror and records the digest on success.
func (t *HTTPTarget) Ship(ctx context.Context, batch Batch, objects []Object, ledger Ledger) error {
	return t.inner.Ship(ctx, batch, objects, ledger)
}

// Handler returns the read-only file handler rooted at the mirror directory.
func (t *HTTPTarget) Handler() http.Handler {
	return http.FileServer(http.Dir(t.inner.Dest()))
}

// Serve listens on addr and serves the mirror until ctx is cancelled. It returns
// when the server stops, including on cancellation.
func (t *HTTPTarget) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", t.addr)
	if err != nil {
		return err
	}
	t.srv = &http.Server{Handler: t.Handler()}
	errCh := make(chan error, 1)
	go func() { errCh <- t.srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		_ = t.srv.Shutdown(shutdownCtx)
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// Close shuts the server down if one is running.
func (t *HTTPTarget) Close() error {
	if t.srv == nil {
		return nil
	}
	return t.srv.Close()
}
