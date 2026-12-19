package scan

import (
	"fmt"
	"path/filepath"
)

// RangeDirName is the directory name for one range. It is the only place the
// shape is defined, because VerifyChain derives the heights from it. A range
// written anywhere else -- flat in its parent directory, for example -- would
// verify on its own but be invisible to VerifyChain.
func RangeDirName(from, to int64) string {
	return fmt.Sprintf("%08d-%08d", from, to)
}

// RangeDir is the directory a range is written to, under out.
func RangeDir(out string, from, to int64) string {
	return filepath.Join(out, RangeDirName(from, to))
}

// ChainReport describes a verified run of contiguous ranges.
type ChainReport struct {
	From    int64
	To      int64
	Ranges  int
	Headers int
	Events  int
	Proofs  int
}

// VerifyChain walks every verified range under dir and checks that they form
// one continuous chain rather than a pile of independently valid ranges.
//
// Three things are checked. Every range verifies on its own, via Verify. The
// ranges are contiguous: each one starts at the height immediately after the
// previous one ends, so a deleted or gapped directory is caught. And each
// range's prev_hash equals the previous range's tip_hash, so the link is
// checked against the header data rather than only the manifest field.
//
// The first range's prev_hash is not checked against anything, because there
// is nothing on disk below it. Contiguity is not completeness: a chain that
// starts at 5000 verifies fine even if 1..4999 were never scanned. Use
// VerifyChainFloor to close that gap against a recorded starting height.
func VerifyChain(dir string) (*ChainReport, error) {
	ranges, err := VerifiedRanges(dir)
	if err != nil {
		return nil, err
	}
	if len(ranges) == 0 {
		return nil, fmt.Errorf("%s: no verified ranges", dir)
	}

	rep := &ChainReport{From: ranges[0].From}
	for i, rg := range ranges {
		m := rg.Manifest
		if i > 0 {
			prev := ranges[i-1]
			if rg.From != prev.To+1 {
				return nil, fmt.Errorf("range %d..%d does not follow %d..%d: expected start %d",
					rg.From, rg.To, prev.From, prev.To, prev.To+1)
			}
			if m.PrevHash != prev.Manifest.TipHash {
				return nil, fmt.Errorf("range %d..%d prev hash %s, previous tip %s",
					rg.From, rg.To, m.PrevHash, prev.Manifest.TipHash)
			}
		}
		rep.To = m.To
		rep.Ranges++
		rep.Headers += m.HeaderCount
		rep.Events += m.EventCount
		rep.Proofs += m.ProofCount
	}
	return rep, nil
}

// VerifyChainFloor is VerifyChain plus a floor check. Contiguity says the
// ranges on disk follow one another; it does not say where the chain starts.
// A run that began at 145000 and later lost its first range directory still
// looks contiguous from 145004 onward.
//
// The floor is a height recorded when the run started. VerifyChainFloor fails
// unless the first range on disk begins exactly there, so a chain that starts
// above the recorded floor is rejected instead of being reported as complete.
// It does not prove the chain reaches genesis -- only that it reaches the
// height someone wrote down and meant.
func VerifyChainFloor(dir string, floor int64) (*ChainReport, error) {
	if floor < 0 {
		return nil, fmt.Errorf("floor %d is not a height", floor)
	}
	rep, err := VerifyChain(dir)
	if err != nil {
		return nil, err
	}
	if rep.From != floor {
		if rep.From > floor {
			return nil, fmt.Errorf("chain starts at %d, above the recorded floor %d: ranges below %d are missing", rep.From, floor, floor)
		}
		return nil, fmt.Errorf("chain starts at %d, below the recorded floor %d", rep.From, floor)
	}
	return rep, nil
}
