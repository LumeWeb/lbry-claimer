package chain

import (
	"fmt"
	"math/big"

	"github.com/lbryio/lbcd/chaincfg"
	"github.com/lbryio/lbcd/chaincfg/chainhash"
	"github.com/lbryio/lbcd/wire"
)

// HashToBig converts a little-endian chainhash.Hash into a big.Int.
func HashToBig(hash *chainhash.Hash) *big.Int {
	buf := *hash
	for i := 0; i < len(buf)/2; i++ {
		buf[i], buf[len(buf)-1-i] = buf[len(buf)-1-i], buf[i]
	}
	return new(big.Int).SetBytes(buf[:])
}

// CompactToBig decodes a compact difficulty target.
func CompactToBig(compact uint32) *big.Int {
	mantissa := compact & 0x007fffff
	isNegative := compact&0x00800000 != 0
	exponent := uint(compact >> 24)

	var bn *big.Int
	if exponent <= 3 {
		mantissa >>= 8 * (3 - exponent)
		bn = big.NewInt(int64(mantissa))
	} else {
		bn = big.NewInt(int64(mantissa))
		bn.Lsh(bn, 8*(exponent-3))
	}
	if isNegative {
		bn = bn.Neg(bn)
	}
	return bn
}

// VerifyPoW checks a header's LBRY proof-of-work against its Bits and the
// mainnet pow limit. This is not a full difficulty-adjustment check;
// VerifyDifficulty checks each header's Bits against the retarget rule.
func VerifyPoW(h *wire.BlockHeader) error {
	target := CompactToBig(h.Bits)
	if target.Sign() <= 0 {
		return fmt.Errorf("invalid target: bits %08x", h.Bits)
	}
	if target.Cmp(chaincfg.MainNetParams.PowLimit) > 0 {
		return fmt.Errorf("target above pow limit: bits %08x", h.Bits)
	}
	pow := h.BlockPoWHash()
	if HashToBig(&pow).Cmp(target) > 0 {
		return fmt.Errorf("insufficient pow: hash %s target %x", pow, target)
	}
	return nil
}
