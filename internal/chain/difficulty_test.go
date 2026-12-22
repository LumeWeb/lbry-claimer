package chain

import (
	"os"
	"testing"

	"github.com/lbryio/lbcd/wire"

	lbrychain "go.lumeweb.com/liblbry/chain"
)

func parseHeaderPack(raw []byte) ([]*wire.BlockHeader, error) {
	var headers []*wire.BlockHeader
	for i := 0; i+lbrychain.HeaderSize <= len(raw); i += lbrychain.HeaderSize {
		h, err := lbrychain.ParseHeader(raw[i : i+lbrychain.HeaderSize])
		if err != nil {
			return nil, err
		}
		headers = append(headers, h)
	}
	return headers, nil
}

func TestVerifyDifficultyRealHeaders(t *testing.T) {
	raw, err := os.ReadFile("testdata/headers-145000.bin")
	if err != nil {
		t.Fatal(err)
	}
	headers, err := parseHeaderPack(raw)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := lbrychain.VerifyDifficulty(lbrychain.LBRYParams(), headers)
	if err != nil {
		t.Fatal(err)
	}
	if checked != len(headers)-2 {
		t.Fatalf("checked %d of %d", checked, len(headers))
	}

	headers[5].Bits ^= 1
	if _, err := lbrychain.VerifyDifficulty(lbrychain.LBRYParams(), headers); err == nil {
		t.Fatal("corrupt Bits accepted")
	}
}

func TestVerifyDifficultyRecentHeaders(t *testing.T) {
	data, err := os.ReadFile("testdata/headers-2244800.bin")
	if err != nil {
		t.Skip(err)
	}
	headers, err := parseHeaderPack(data)
	if err != nil {
		t.Fatal(err)
	}
	n, err := lbrychain.VerifyDifficulty(lbrychain.LBRYParams(), headers)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(headers)-2 {
		t.Fatalf("checked %d, want %d", n, len(headers)-2)
	}
}
