package claim

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/golang/protobuf/proto"
	pb "github.com/lbryio/types/v2/go"
)

// Vector constants are a real channel certificate, the signed value that
// certificate signs, and the signing transaction's first input, from
// lbryschema.go's test data. The txid constant is display order; wire order
// is its reverse. The channel-id constant is the certificate claim's display
// id, which reverses to the envelope's internal-order channel id.
const (
	vectorCertHex   = "00125a0a583056301006072a8648ce3d020106052b8104000a034200045a0343c155302280da01ae0001b7295241eb03c42a837acf92ccb9680892f7db50fd1d3c14b28bb594e304f05fc4ae7c1f222a85d1d1a3461b3cfb9906f66cb5"
	vectorSignedHex = "015cb78e424a34fbf79b67f9107430427aa62373e69b4998a29ecec8f14a9e0a213a043ced8064c069d7e464b5fd3ccb92b45bd59b15c0e1bb27e3c366d43f86a9a6b5ad42647a1aad69a73ac50b19ae3ec978c2c70aa2010a99010a301c662f19abc461e7eddecf165adfa7fca569e209773f3db31241c1e297f0a8d5b3e4768828b065fbeb1d6776f61073f6121b3031202d20556e6d6173746572656420496d70756c7365732e377a187a22146170706c69636174696f6e2f782d6578742d377a32302eb61ea475017e28c013616a56c1219ba90dc35fffff453d9675146f648f66634e0d1516528d37aba9f5801229d9f2181a044e6f6e6542087465737420707562520062020801"
	vectorTxIDHex   = "becb96a4a2e66bd24f083772fe9da904654ea9b5f07cc5bfbee233355911ddb1"
	vectorChanIDHex = "e67323a67a42307410f9679bf7fb344a428eb75c"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex constant: %v", err)
	}
	return b
}

// vectorOutpoint builds the 36-byte first-input material: reversed (wire
// order) txid plus vout little-endian.
func vectorOutpoint(t *testing.T) []byte {
	t.Helper()
	txid := mustHex(t, vectorTxIDHex)
	out := make([]byte, signOutpointSize)
	for i := range txid {
		out[i] = txid[len(txid)-1-i]
	}
	binary.LittleEndian.PutUint32(out[32:], 0)
	return out
}

func TestCertificatePublicKeyVector(t *testing.T) {
	pub, ok := CertificatePublicKey(mustHex(t, vectorCertHex))
	if !ok {
		t.Fatal("certificate vector rejected")
	}
	if len(pub) != uncompressedPointSize || pub[0] != 0x04 {
		t.Fatalf("point: len=%d first=%02x", len(pub), pub[0])
	}
}

func TestSplitSignedVector(t *testing.T) {
	chid, sig, body, ok := splitSigned(mustHex(t, vectorSignedHex))
	if !ok {
		t.Fatal("signed vector did not parse")
	}
	display := mustHex(t, vectorChanIDHex)
	want := make([]byte, len(display))
	for i := range display {
		want[i] = display[len(display)-1-i]
	}
	if hex.EncodeToString(chid) != hex.EncodeToString(want) {
		t.Fatalf("chid %x does not reverse the certificate's display id", chid)
	}
	if len(sig) != 64 || len(body) == 0 {
		t.Fatalf("sig=%d body=%d", len(sig), len(body))
	}
}

func TestVerifySignedValueVector(t *testing.T) {
	cert := mustHex(t, vectorCertHex)
	signed := mustHex(t, vectorSignedHex)
	outpoint := vectorOutpoint(t)
	pub, ok := CertificatePublicKey(cert)
	if !ok {
		t.Fatal("certificate vector rejected")
	}
	if !VerifySignedValue(signed, pub, outpoint) {
		t.Fatal("reference vector did not verify")
	}

	flip := func(b []byte, i int) []byte {
		c := append([]byte(nil), b...)
		c[i] ^= 0x01
		return c
	}
	if VerifySignedValue(flip(signed, signedHeaderSize-1), pub, outpoint) {
		t.Fatal("tampered signature verified")
	}
	if VerifySignedValue(flip(signed, len(signed)-1), pub, outpoint) {
		t.Fatal("tampered body verified")
	}
	badVout := append([]byte(nil), outpoint...)
	binary.LittleEndian.PutUint32(badVout[32:], 1)
	if VerifySignedValue(signed, pub, badVout) {
		t.Fatal("wrong vout verified")
	}
	badHash := flip(outpoint, 0)
	if VerifySignedValue(signed, pub, badHash) {
		t.Fatal("wrong previous hash verified")
	}
}

func TestVerifySignedValueRejectsMalformed(t *testing.T) {
	signed := mustHex(t, vectorSignedHex)
	zeroPub := make([]byte, uncompressedPointSize)
	out := make([]byte, signOutpointSize)
	if VerifySignedValue(nil, zeroPub, out) {
		t.Fatal("nil value verified")
	}
	if VerifySignedValue(signed[:signedHeaderSize-1], zeroPub, out) {
		t.Fatal("truncated value verified")
	}
	if VerifySignedValue(mustHex(t, vectorCertHex), zeroPub, out) {
		t.Fatal("unsigned value verified as signed")
	}
	if VerifySignedValue(signed, make([]byte, uncompressedPointSize-1), out) {
		t.Fatal("wrong key size accepted")
	}
	if VerifySignedValue(signed, make([]byte, uncompressedPointSize), make([]byte, signOutpointSize-1)) {
		t.Fatal("wrong outpoint size accepted")
	}
}

func TestCertificatePublicKeyRejectsNonCertificates(t *testing.T) {
	stream := &pb.Claim{Type: &pb.Claim_Stream{Stream: &pb.Stream{}}}
	b, err := proto.Marshal(stream)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := CertificatePublicKey(append([]byte{valueVersionUnsigned}, b...)); ok {
		t.Fatal("stream claim accepted as a certificate")
	}
	garbageKey := &pb.Channel{PublicKey: []byte{0xff}}
	c := &pb.Claim{Type: &pb.Claim_Channel{Channel: garbageKey}}
	b, err = proto.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := CertificatePublicKey(append([]byte{valueVersionUnsigned}, b...)); ok {
		t.Fatal("garbage key accepted as a certificate")
	}
	if _, ok := CertificatePublicKey(mustHex(t, vectorSignedHex)); ok {
		t.Fatal("signed value accepted as a certificate")
	}
	if _, ok := CertificatePublicKey([]byte{valueVersionUnsigned, 0xff, 0xff, 0xff}); ok {
		t.Fatal("junk payload accepted as a certificate")
	}
	if _, ok := CertificatePublicKey(nil); ok {
		t.Fatal("empty value accepted as a certificate")
	}
}
