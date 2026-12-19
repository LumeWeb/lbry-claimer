package source

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/avast/retry-go/v5"
	"github.com/lbryio/lbcd/chaincfg/chainhash"
)

// Mempool is the small block-explorer surface this rebuild needs: tip height,
// hash by height, and raw block by hash. It deliberately does not implement
// transaction or proof endpoints yet.
type Mempool struct {
	BaseURL string
	HTTP    *http.Client
	UA      string
	Retries int
}

func NewMempool(baseURL string) *Mempool {
	return &Mempool{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP:    &http.Client{Timeout: 60 * time.Second},
		UA:      "Mozilla/5.0 (compatible; lbry-index/1)",
		Retries: 4,
	}
}

// maxErrorBody bounds how much of a response body is quoted in an error, and
// therefore how much is read from a non-2xx body. A gateway or proxy error page
// can be megabytes, and the message is logged on every retry.
const maxErrorBody = 256

func (c *Mempool) TipHeight(ctx context.Context) (int64, error) {
	body, err := c.get(ctx, "/api/blocks/tip/height")
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(string(bytes.TrimSpace(body)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse tip height %q: %w", quoteBody(body), err)
	}
	return n, nil
}

func (c *Mempool) BlockHashAt(ctx context.Context, height int64) (string, error) {
	body, err := c.get(ctx, fmt.Sprintf("/api/block-height/%d", height))
	if err != nil {
		return "", err
	}
	hash := string(bytes.TrimSpace(body))
	if !isBlockHash(hash) {
		return "", fmt.Errorf("unexpected block hash %q at %d", quoteBody(body), height)
	}
	return hash, nil
}

func (c *Mempool) RawBlockAt(ctx context.Context, height int64) ([]byte, string, error) {
	hash, err := c.BlockHashAt(ctx, height)
	if err != nil {
		return nil, "", err
	}
	raw, err := c.get(ctx, fmt.Sprintf("/api/block/%s/raw", hash))
	if err != nil {
		return nil, "", err
	}
	return raw, hash, nil
}

func (c *Mempool) get(ctx context.Context, path string) ([]byte, error) {
	url := c.BaseURL + path
	attempts := c.Retries
	if attempts <= 0 {
		attempts = 1
	}
	return retry.NewWithData[[]byte](
		retry.Context(ctx),
		retry.Attempts(uint(attempts)),
		retry.Delay(200*time.Millisecond),
		retry.MaxJitter(100*time.Millisecond),
		retry.DelayType(retry.CombineDelay(retry.BackOffDelay, retry.RandomDelay)),
		retry.LastErrorOnly(true),
	).Do(func() ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, retry.Unrecoverable(err)
		}
		req.Header.Set("User-Agent", c.UA)
		req.Header.Set("Accept", "*/*")

		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		// Branch on the status before reading the body. A non-2xx response is a
		// gateway or proxy error page that can be megabytes, and only a short
		// prefix of it belongs in the message. Reading the whole body first would
		// allocate it on every retry and then discard almost all of it. The +1 lets
		// quoteBody tell a truncated body from a complete one.
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			prefix, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody+1))
			_ = resp.Body.Close()
			if readErr != nil {
				return nil, readErr
			}
			// Only rate limiting and server errors are worth retrying. A 404 or a
			// malformed body will not fix itself.
			err = fmt.Errorf("GET %s: %s: %q", path, resp.Status, quoteBody(prefix))
			if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
				return nil, retry.Unrecoverable(err)
			}
			return nil, err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		return body, nil
	})
}

// isBlockHash reports whether s is a block hash: 32 bytes written in hex. The
// hash is pasted into the next request path, so anything that is not hex would
// rewrite that path.
func isBlockHash(s string) bool {
	if len(s) != 2*chainhash.HashSize {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// quoteBody returns a short prefix of a response body for an error message.
func quoteBody(body []byte) string {
	body = bytes.TrimSpace(body)
	if len(body) > maxErrorBody {
		return string(body[:maxErrorBody]) + "..."
	}
	return string(body)
}
