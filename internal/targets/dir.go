package targets

import (
	"context"
	"os"
	"path/filepath"
)

// DirTarget mirrors a range's committed artifacts into a directory, keeping the
// store's relative layout. It is headless: no terminal, no prompts.
type DirTarget struct {
	name     string
	destDir  string
	storeDir string
}

// NewDir builds a directory target shipping from storeDir into destDir.
func NewDir(name, storeDir, destDir string) *DirTarget {
	// The store path is resolved once here: a relative store.dir would make
	// symlink bodies resolve against the mirror directory instead of the
	// working directory, dangling every link.

	if storeDir != "" {
		if abs, err := filepath.Abs(storeDir); err == nil {
			storeDir = abs
		}
	}
	return &DirTarget{name: name, storeDir: storeDir, destDir: destDir}
}

// Name identifies the target in logs and its ledger directory.
func (t *DirTarget) Name() string { return t.name }

// Dest returns the mirror directory this target writes into.
func (t *DirTarget) Dest() string { return t.destDir }

// Interactive reports that a directory needs no terminal.
func (t *DirTarget) Interactive() bool { return false }

// Setup creates the destination directory. Failure here is fatal before scan.
func (t *DirTarget) Setup(ctx context.Context, term Terminal) error {
	if t.storeDir == "" || t.destDir == "" {
		return errUnconfigured(t.name)
	}
	return os.MkdirAll(t.destDir, 0o755)
}

// Plan mirrors every committed artifact under its store-relative path.
func (t *DirTarget) Plan(batch Batch) ([]Object, error) {
	out := make([]Object, 0, len(batch.Artifacts))
	for _, art := range batch.Artifacts {
		out = append(out, Object{Name: art.RelPath, Body: CopyFrom(art.RelPath)})
	}
	return out, nil
}

// Ship writes planned objects with temp-then-rename, skipping a digest the
// ledger already recorded.
func (t *DirTarget) Ship(ctx context.Context, batch Batch, objects []Object, ledger Ledger) error {
	if ledger.Shipped(batch.Digest) {
		return nil
	}
	for _, obj := range objects {
		if err := t.write(obj); err != nil {
			return err
		}
	}
	return ledger.Record(batch.Digest)
}

// Close releases nothing; the target holds no handles.
func (t *DirTarget) Close() error { return nil }

// write places one object at its destination name.
func (t *DirTarget) write(obj Object) error {
	dest := filepath.Join(t.destDir, obj.Name)
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	kind, ok := obj.Body.Form()
	if !ok {
		return errUnconfigured(t.name)
	}
	switch kind {
	case bodySymlink:
		if err := os.Remove(dest); err != nil && !os.IsNotExist(err) {
			return err
		}
		return os.Symlink(obj.Body.symlink, dest)
	case bodyRaw:
		return writeFileAtomic(dest, obj.Body.data)
	default:
		data, err := os.ReadFile(filepath.Join(t.storeDir, obj.Body.from))
		if err != nil {
			return err
		}
		return writeFileAtomic(dest, data)
	}
}

// writeFileAtomic writes tmp then renames over dest.
func writeFileAtomic(dest string, data []byte) error {
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

// errUnconfigured names a target missing what its driver needs.
func errUnconfigured(name string) error {
	return &TargetError{Name: name, Msg: "target is declared but not configured"}
}

// TargetError reports a target that cannot ship as declared.
type TargetError struct {
	Name string
	Msg  string
}

func (e *TargetError) Error() string { return "target " + e.Name + ": " + e.Msg }
