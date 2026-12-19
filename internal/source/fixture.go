package source

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/lbryio/lbcd/wire"
)

// BlockSource is the scanner's view of a chain. The fixture reader and the
// mempool client both satisfy it, so tests never need the network.
type BlockSource interface {
	TipHeight(ctx context.Context) (int64, error)
	BlockHashAt(ctx context.Context, height int64) (string, error)
	RawBlockAt(ctx context.Context, height int64) ([]byte, string, error)
}

// Fixture reads <dir>/<height>.bin files.
type Fixture struct {
	Dir string
}

func NewFixture(dir string) (*Fixture, error) {
	st, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	return &Fixture{Dir: dir}, nil
}

func (f *Fixture) path(height int64) string {
	return filepath.Join(f.Dir, strconv.FormatInt(height, 10)+".bin")
}

func (f *Fixture) TipHeight(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(f.Dir)
	if err != nil {
		return 0, err
	}
	var tip int64 = -1
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".bin") {
			continue
		}
		h, err := strconv.ParseInt(strings.TrimSuffix(e.Name(), ".bin"), 10, 64)
		if err != nil {
			continue
		}
		if h > tip {
			tip = h
		}
	}
	if tip < 0 {
		return 0, fmt.Errorf("fixture %s has no <height>.bin files", f.Dir)
	}
	return tip, nil
}

func (f *Fixture) read(ctx context.Context, height int64) ([]byte, *wire.MsgBlock, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(f.path(height))
	if err != nil {
		return nil, nil, err
	}
	var block wire.MsgBlock
	if err := block.Deserialize(bytes.NewReader(raw)); err != nil {
		return nil, nil, fmt.Errorf("fixture %d: %w", height, err)
	}
	return raw, &block, nil
}

func (f *Fixture) BlockHashAt(ctx context.Context, height int64) (string, error) {
	_, block, err := f.read(ctx, height)
	if err != nil {
		return "", err
	}
	return block.BlockHash().String(), nil
}

func (f *Fixture) RawBlockAt(ctx context.Context, height int64) ([]byte, string, error) {
	raw, block, err := f.read(ctx, height)
	if err != nil {
		return nil, "", err
	}
	return raw, block.BlockHash().String(), nil
}
