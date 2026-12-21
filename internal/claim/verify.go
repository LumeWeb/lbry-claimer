package claim

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"

	"github.com/btcsuite/btcd/btcec"
	"github.com/golang/protobuf/proto"
	pb "github.com/lbryio/types/v2/go"
)

// publicKeyInfo is the PKIX SubjectPublicKeyInfo shape carried inside a
// channel certificate. The curve OID (1.3.132.0.10, secp256k1) has no
// crypto/x509 support, so the DER is decoded structurally here.
type publicKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

const (
	// uncompressedPointSize is the width of an uncompressed secp256k1 point.
	uncompressedPointSize = 65
	// signOutpointSize is the first-input verification material: wire-order
	// previous hash (32) plus vout little-endian (4). The vout ordering
	// differs from ClaimIDFromOutpoint, which hashes the big-endian vout.
	signOutpointSize = 36
)

// CertificatePublicKey extracts a channel's secp256k1 public key from a
// certificate claim value: an unsigned envelope whose payload is a channel
// claim. The result is the 65-byte uncompressed point, ready for
// VerifySignedValue. Values that are not unsigned-envelope channel
// certificates, and keys that do not parse as PKIX holding exactly one
// uncompressed point, return false.
func CertificatePublicKey(value []byte) ([]byte, bool) {
	if len(value) < 1 || value[0] != valueVersionUnsigned {
		return nil, false
	}
	var c pb.Claim
	if err := proto.Unmarshal(value[1:], &c); err != nil {
		return nil, false
	}
	ch := c.GetChannel()
	if ch == nil || len(ch.GetPublicKey()) == 0 {
		return nil, false
	}
	var info publicKeyInfo
	rest, err := asn1.Unmarshal(ch.GetPublicKey(), &info)
	if err != nil || len(rest) != 0 || len(info.PublicKey.Bytes) != uncompressedPointSize {
		return nil, false
	}
	return []byte(info.PublicKey.Bytes), true
}

// VerifySignedValue reports whether a signed claim value carries a valid
// signature for the given channel key over the given publishing-transaction
// outpoint. pubKey is the 65-byte uncompressed point from
// CertificatePublicKey; outpoint is the 36-byte material from an event's
// SignOutpoint field. The digest is sha256(outpoint || channel id || body),
// matching lbryschema's claim signing: R is sig[:32], S is sig[32:].
func VerifySignedValue(value, pubKey, outpoint []byte) bool {
	if len(pubKey) != uncompressedPointSize || len(outpoint) != signOutpointSize {
		return false
	}
	chid, sig, body, ok := splitSigned(value)
	if !ok {
		return false
	}
	pub, err := btcec.ParsePubKey(pubKey, btcec.S256())
	if err != nil {
		return false
	}
	digest := sha256.Sum256(concat(outpoint, chid, body))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	return ecdsa.Verify(pub.ToECDSA(), digest[:], r, s)
}

// splitSigned splits a signed envelope into its channel id, signature, and
// body, reusing the envelope constants from the value decoder.
func splitSigned(value []byte) (chid, sig, body []byte, ok bool) {
	if len(value) < signedHeaderSize || value[0] != valueVersionSigned {
		return nil, nil, nil, false
	}
	return value[1 : 1+channelIDSize],
		value[1+channelIDSize : signedHeaderSize],
		value[signedHeaderSize:], true
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
