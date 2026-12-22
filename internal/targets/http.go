package targets

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

// HTTPTarget is a directory mirror exposed read-only over HTTP. The file driver
// does the shipping into destDir; the http config only wraps that directory with
// a server rooted at it. There is no API and no token: what readers fetch is
// exactly the bytes on disk, laid out as the store lays them out.
type HTTPTarget struct {
	inner *DirTarget
	addr  string
	ln    net.Listener
	srv   *http.Server
}

// shutdownTimeout bounds how long Serve waits for open connections to drain.
const shutdownTimeout = 5 * time.Second

// NewHTTP builds a directory mirror at destDir exposed over HTTP on addr.
func NewHTTP(name, storeDir, destDir, addr string) *HTTPTarget {
	return &HTTPTarget{inner: NewDir(name, storeDir, destDir), addr: addr}
}

// Name identifies the target in logs and its ledger directory.
func (t *HTTPTarget) Name() string { return t.inner.Name() }

// Interactive reports that neither mirror nor server needs a terminal.
func (t *HTTPTarget) Interactive() bool { return false }

// Setup creates the mirror and binds the listen address, so an address already
// in use fails configuration before any scan work starts.
func (t *HTTPTarget) Setup(ctx context.Context, term Terminal) error {
	if strings.TrimSpace(t.addr) == "" {
		return errUnconfigured(t.Name())
	}
	if err := t.inner.Setup(ctx, term); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", t.addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", t.addr, err)
	}
	t.ln = ln
	return nil
}

// Plan links every artifact into the store instead of copying it, so the
// mirror costs no bytes beyond the links. The server is read-only and shipping
// only creates links, so nothing ever writes through one; a link dangles only
// if the store itself loses the file.
func (t *HTTPTarget) Plan(batch Batch) ([]Object, error) {
	out := make([]Object, 0, len(batch.Artifacts))
	for _, art := range batch.Artifacts {
		out = append(out, Object{Name: art.RelPath, Body: Symlink(filepath.Join(t.inner.storeDir, art.RelPath))})
	}
	return out, nil
}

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
	if t.ln == nil {
		return errors.New("serve before setup")
	}
	t.srv = &http.Server{Handler: t.Handler()}
	errCh := make(chan error, 1)
	go func() { errCh <- t.srv.Serve(t.ln) }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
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

// Close shuts the server down if one is running, and releases the listener
// Setup bound when no server was started.
func (t *HTTPTarget) Close() error {
	if t.srv != nil {
		return t.srv.Close()
	}
	if t.ln != nil {
		return t.ln.Close()
	}
	return nil
}
