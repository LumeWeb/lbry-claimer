// Package targets ships one range's committed artifacts to declared
// destinations. A driver translates a Batch into destination objects and ships
// them idempotently against a ledger. Nothing here reads the chain; the commit
// window in the daemon is what makes a Batch trustworthy.
package targets

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// ArtifactKind names the class of a committed artifact.
type ArtifactKind string

const (
	KindRangeFile     ArtifactKind = "range-file"
	KindRangeManifest ArtifactKind = "range-manifest"
	KindIndexView     ArtifactKind = "index-view"
	KindTrieView      ArtifactKind = "trie-view"
	KindShardSlot     ArtifactKind = "shard-slot"
	KindNameChunk     ArtifactKind = "name-chunk"
)

// Artifact is one committed file a driver may ship. RelPath is relative to the
// data dir as it sits on disk; Digest is the sha256 of the file body.
type Artifact struct {
	Kind    ArtifactKind
	RelPath string
	Digest  string
	Size    int64
}

// Batch is one range's committed artifacts, read-only. Digest identifies the
// range for the ledger and for content-addressed object names.
type Batch struct {
	Height    int64
	To        int64
	TipHash   string
	Digest    string
	Artifacts []Artifact
}

// bodyKind is which form a Body carries; zero means none, so an unconstructed
// Body is invalid rather than accidentally a copy of nothing.
type bodyKind uint8

const (
	bodyNone bodyKind = iota
	bodyArtifact
	bodyRaw
	bodySymlink
)

// Body is how an object's bytes reach the destination: copied from a committed
// artifact, synthesized here, or a symlink to another object name. Exactly one
// form, chosen by CopyFrom, Raw, or Symlink.
type Body struct {
	kind    bodyKind
	from    string
	data    []byte
	symlink string
}

// CopyFrom builds a body whose bytes come from a committed artifact path.
func CopyFrom(relPath string) Body { return Body{kind: bodyArtifact, from: relPath} }

// Raw builds a body carrying synthesized bytes.
func Raw(data []byte) Body {
	out := make([]byte, len(data))
	copy(out, data)
	return Body{kind: bodyRaw, data: out}
}

// Symlink builds a body that links to another object name at the destination.
func Symlink(target string) Body { return Body{kind: bodySymlink, symlink: target} }

// Form reports which body form is set and whether it is valid. The zero Body is
// not valid; no constructor can produce two forms at once.
func (b Body) Form() (bodyKind, bool) {
	if b.kind == bodyNone {
		return bodyNone, false
	}
	return b.kind, true
}

// Object is a driver's declaration of one destination entry: a name the
// destination will hold and the body that fills it.
type Object struct {
	Name string
	Body Body
}

// Terminal is the stdio bundle an interactive Setup owns exclusively while it
// runs. The scan loop touches nothing else meanwhile.
type Terminal interface {
	Stdin() io.Reader
	Stdout() io.Writer
	Stderr() io.Writer
	IsTTY() bool
}

// Ledger records shipped range digests for one target. It is progress only; the
// committed artifacts remain the source of truth.
type Ledger interface {
	Shipped(digest string) bool
	Record(digest string) error
}

// Target ships one range's committed artifacts to one destination.
type Target interface {
	// Name identifies the target in logs and in its ledger directory.
	Name() string
	// Interactive reports whether Setup may need the terminal.
	Interactive() bool
	// Setup validates credentials or configuration once per process. Failure is
	// fatal before any scan work, including a target declared but unconfigured.
	Setup(ctx context.Context, term Terminal) error
	// Plan translates one committed range into destination objects. Drivers own
	// this translation: mirror, flatten, pack, or symlink as the destination fits.
	Plan(batch Batch) ([]Object, error)
	// Ship writes planned objects idempotently and records the range digest in
	// the ledger on success.
	Ship(ctx context.Context, batch Batch, objects []Object, ledger Ledger) error
	Close() error
}

// FileLedger is a Ledger backed by one JSONL file, rewritten atomically after
// each record so a crash leaves either the old list or the new one.
type FileLedger struct {
	path   string
	digest map[string]struct{}
}

// OpenLedger reads or creates the ledger stored at path. The caller owns where
// that path lives; progress state stays outside the durable store. A missing
// file reads as an empty ledger.
func OpenLedger(path string) (*FileLedger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	l := &FileLedger{path: path, digest: make(map[string]struct{})}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return l, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			var row struct {
				Digest string `json:"digest"`
			}
			if err := json.Unmarshal(line, &row); err == nil && row.Digest != "" {
				l.digest[row.Digest] = struct{}{}
			}
		}
		if err != nil {
			if err == io.EOF {
				return l, nil
			}
			return nil, err
		}
	}
}

// Shipped reports whether the digest was recorded by an earlier run.
func (l *FileLedger) Shipped(digest string) bool {
	_, ok := l.digest[digest]
	return ok
}

// Record appends the digest and rewrites the file atomically.
func (l *FileLedger) Record(digest string) error {
	if _, ok := l.digest[digest]; ok {
		return nil
	}
	l.digest[digest] = struct{}{}
	rows := make([][]byte, 0, len(l.digest))
	for d := range l.digest {
		line, err := json.Marshal(struct {
			Digest string `json:"digest"`
		}{Digest: d})
		if err != nil {
			return err
		}
		rows = append(rows, line)
	}
	tmp := l.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, r := range rows {
		if _, err := w.Write(r); err != nil {
			_ = f.Close()
			return err
		}
		if _, err := w.Write([]byte("\n")); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, l.path)
}

// Stdio returns a Terminal over the process streams. IsTTY reports whether
// stdin is a character device, so an interactive driver can refuse to hang.
func Stdio() Terminal { return stdioTerminal{} }

type stdioTerminal struct{}

func (stdioTerminal) Stdin() io.Reader  { return os.Stdin }
func (stdioTerminal) Stdout() io.Writer { return os.Stdout }
func (stdioTerminal) Stderr() io.Writer { return os.Stderr }

func (stdioTerminal) IsTTY() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
