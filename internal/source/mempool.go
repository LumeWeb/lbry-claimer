package source

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/avast/retry-go/v5"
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

func (c *Mempool) TipHeight(ctx context.Context) (int64, error) {
	body, err := c.get(ctx, "/api/blocks/tip/height")
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(body)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse tip height %q: %w", body, err)
	}
	return n, nil
}

func (c *Mempool) BlockHashAt(ctx context.Context, height int64) (string, error) {
	body, err := c.get(ctx, fmt.Sprintf("/api/block-height/%d", height))
	if err != nil {
		return "", err
	}
	hash := strings.TrimSpace(string(body))
	if len(hash) != 64 {
		return "", fmt.Errorf("unexpected block hash %q at %d", hash, height)
	}
	return hash, nil
}

func (c *Mempool) RawBlockAt(ctx context.Context, height int64) ([]byte, string, error) {
	hash, err := c.BlockHashAt(ctx, height)
	if err != nil {
		return nil, "", err
	}
	raw, err := c.get(ctx, "/api/block/"+hash+"/raw")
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
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return body, nil
		}
		// Only rate limiting and server errors are worth retrying. A 404 or a
		// malformed body will not fix itself.
		err = fmt.Errorf("GET %s: %s: %s", path, resp.Status, strings.TrimSpace(string(body)))
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
			return nil, retry.Unrecoverable(err)
		}
		return nil, err
	})
}
