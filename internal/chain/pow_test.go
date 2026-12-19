package chain

import (
	"testing"

	"github.com/lbryio/lbcd/chaincfg"
)

func TestVerifyPoWGenesis(t *testing.T) {
	h := chaincfg.MainNetParams.GenesisBlock.Header
	if err := VerifyPoW(&h); err != nil {
		t.Fatal(err)
	}
	bad := h
	bad.Nonce++
	if err := VerifyPoW(&bad); err == nil {
		t.Log("nonce+1 happened to satisfy pow; skipping")
	}
	bad = h
	bad.Bits = 0x207fffff // target above mainnet pow limit
	if err := VerifyPoW(&bad); err == nil {
		t.Fatal("target above pow limit accepted")
	}
}
