package chain

import (
	"testing"

	"github.com/lbryio/lbcd/chaincfg"

	lbrychain "go.lumeweb.com/liblbry/chain"
)

func TestVerifyPoWGenesis(t *testing.T) {
	h := chaincfg.MainNetParams.GenesisBlock.Header
	if err := lbrychain.VerifyPoW(lbrychain.LBRYParams(), &h); err != nil {
		t.Fatal(err)
	}
	bad := h
	bad.Nonce++
	if err := lbrychain.VerifyPoW(lbrychain.LBRYParams(), &bad); err == nil {
		t.Log("nonce+1 happened to satisfy pow; skipping")
	}
	bad = h
	bad.Bits = 0x207fffff // target above mainnet pow limit
	if err := lbrychain.VerifyPoW(lbrychain.LBRYParams(), &bad); err == nil {
		t.Fatal("target above pow limit accepted")
	}
}
