package chain

import (
	"fmt"
	"math/big"
	"time"

	"github.com/lbryio/lbcd/chaincfg"
	"github.com/lbryio/lbcd/wire"
)

// bigToCompact converts a target to compact Bits form.
func bigToCompact(n *big.Int) uint32 {
	if n.Sign() == 0 {
		return 0
	}
	neg := n.Sign() < 0
	m := new(big.Int).Abs(n)
	exponent := uint(len(m.Bytes()))
	var mantissa uint32
	if exponent <= 3 {
		mantissa = uint32(m.Bits()[0]) << (8 * (3 - exponent))
	} else {
		t := new(big.Int).Set(m)
		mantissa = uint32(t.Rsh(t, 8*(exponent-3)).Bits()[0])
	}
	if mantissa&0x00800000 != 0 {
		mantissa >>= 8
		exponent++
	}
	compact := uint32(exponent<<24) | mantissa
	if neg {
		compact |= 0x00800000
	}
	return compact
}

// CalcNextRequiredBits implements LBRY's per-block difficulty retarget.
// LBRY sets TargetTimespan == TargetTimePerBlock, so the retarget interval is
// one block; the parent and the block before it are enough.
func CalcNextRequiredBits(parent, first *wire.BlockHeader) (uint32, error) {
	target := int64(chaincfg.MainNetParams.TargetTimespan / time.Second)
	perBlock := int64(chaincfg.MainNetParams.TargetTimePerBlock / time.Second)
	blocksBack := target / perBlock
	if blocksBack != 1 {
		return 0, fmt.Errorf("unsupported retarget interval %d blocks", blocksBack)
	}

	actual := parent.Timestamp.Unix() - first.Timestamp.Unix()
	adjusted := target + (actual-target)/8
	minRetarget := target - target/8
	maxRetarget := target + target/2
	if adjusted < minRetarget {
		adjusted = minRetarget
	} else if adjusted > maxRetarget {
		adjusted = maxRetarget
	}

	oldTarget := CompactToBig(parent.Bits)
	newTarget := new(big.Int).Mul(oldTarget, big.NewInt(adjusted))
	newTarget.Div(newTarget, big.NewInt(target))
	if newTarget.Cmp(chaincfg.MainNetParams.PowLimit) > 0 {
		newTarget.Set(chaincfg.MainNetParams.PowLimit)
	}
	return bigToCompact(newTarget), nil
}

// VerifyDifficulty checks expected Bits for every header that has enough
// predecessors. It returns the number of headers actually checked.
func VerifyDifficulty(headers []*wire.BlockHeader) (int, error) {
	target := int64(chaincfg.MainNetParams.TargetTimespan / time.Second)
	perBlock := int64(chaincfg.MainNetParams.TargetTimePerBlock / time.Second)
	blocksBack := int(target / perBlock)
	if blocksBack < 1 {
		return 0, fmt.Errorf("invalid retarget interval")
	}
	checked := 0
	for i := blocksBack + 1; i < len(headers); i++ {
		want, err := CalcNextRequiredBits(headers[i-1], headers[i-1-blocksBack])
		if err != nil {
			return checked, err
		}
		if headers[i].Bits != want {
			return checked, fmt.Errorf("height index %d: bits %08x want %08x",
				i, headers[i].Bits, want)
		}
		checked++
	}
	return checked, nil
}
