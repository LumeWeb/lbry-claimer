package claim

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/golang/protobuf/proto"
	legacypb "github.com/lbryio/types/v1/go"
	pb "github.com/lbryio/types/v2/go"
)

func mustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDecodeV2StreamSources pins the v2 path: every content hash the stream
// source declares becomes a ValueSource in sdhash-then-hash-then-infohash
// order, hex-encoded. Adaptation from the reference test: it asserted the full
// metadata shape; this decoder carries only sources.
func TestDecodeV2StreamSources(t *testing.T) {
	raw := mustMarshal(t, &pb.Claim{
		Type: &pb.Claim_Stream{Stream: &pb.Stream{
			Source: &pb.Source{
				SdHash:     []byte{4, 5},
				Hash:       []byte{1, 2, 3},
				BtInfohash: []byte{6, 7},
			},
		}},
	})
	m, status := Decode(raw)
	if status != MetaOK || m == nil {
		t.Fatalf("status = %v, meta = %+v", status, m)
	}
	want := []ValueSource{
		{Kind: sourceKindSDHash, Hash: "0405"},
		{Kind: sourceKindHash, Hash: "010203"},
		{Kind: sourceKindBTInfohash, Hash: "0607"},
	}
	if len(m.Sources) != len(want) {
		t.Fatalf("sources = %+v, want %+v", m.Sources, want)
	}
	for i := range want {
		if m.Sources[i] != want[i] {
			t.Errorf("source %d = %+v, want %+v", i, m.Sources[i], want[i])
		}
	}
}

// TestDecodeV2NonStreamDeclaresNoContent pins that channel covers, reposts,
// and collections declare no content source: the cover image is a metadata
// image, not the claim's content, and nothing reads it yet.
func TestDecodeV2NonStreamDeclaresNoContent(t *testing.T) {
	cases := map[string]*pb.Claim{
		"channel": {
			Type: &pb.Claim_Channel{Channel: &pb.Channel{
				Cover: &pb.Source{SdHash: []byte{1}, Url: "https://example/cover.png"},
			}},
			Title: "Channel",
		},
		"repost": {
			Type:  &pb.Claim_Repost{Repost: &pb.ClaimReference{ClaimHash: []byte{1, 2, 3}}},
			Title: "Repost",
		},
	}
	for name, c := range cases {
		m, status := Decode(mustMarshal(t, c))
		if status != MetaOK || m == nil {
			t.Errorf("%s: status = %v, meta = %+v", name, status, m)
			continue
		}
		if len(m.Sources) != 0 {
			t.Errorf("%s: sources = %+v, want none", name, m.Sources)
		}
	}
}

// TestDecodeV1StreamAndCertificate ports the reference legacy-wrapper cases:
// a stream source of type lbry_sd_hash decodes as an sdhash, and a certificate
// declares no content source.
func TestDecodeV1StreamAndCertificate(t *testing.T) {
	version := legacypb.Claim__0_0_1
	claimType := legacypb.Claim_streamType
	streamVersion := legacypb.Stream__0_0_1
	metadataVersion := legacypb.Metadata__0_0_3
	sourceVersion := legacypb.Source__0_0_1
	sourceType := legacypb.Source_lbry_sd_hash
	language := legacypb.Metadata_en
	title, desc, author, license := "Legacy", "old", "bob", "CC0"
	nsfw := false
	contentType := "video/mp4"
	raw := mustMarshal(t, &legacypb.Claim{
		Version:   &version,
		ClaimType: &claimType,
		Stream: &legacypb.Stream{
			Version: &streamVersion,
			// Stream.metadata is a required proto2 field; the decoder does not
			// read it, but the message cannot marshal without it.
			Metadata: &legacypb.Metadata{
				Version:     &metadataVersion,
				Language:    &language,
				Title:       &title,
				Description: &desc,
				Author:      &author,
				License:     &license,
				Nsfw:        &nsfw,
			},
			Source: &legacypb.Source{
				Version:     &sourceVersion,
				SourceType:  &sourceType,
				Source:      []byte{0xde, 0xad},
				ContentType: &contentType,
			},
		},
	})
	m, status := Decode(raw)
	if status != MetaOK || m == nil {
		t.Fatalf("status = %v, meta = %+v", status, m)
	}
	want := ValueSource{Kind: sourceKindSDHash, Hash: "dead"}
	if len(m.Sources) != 1 || m.Sources[0] != want {
		t.Errorf("sources = %+v, want [%+v]", m.Sources, want)
	}

	certType := legacypb.Claim_certificateType
	certVersion := legacypb.Certificate__0_0_1
	keyType := legacypb.KeyType_NIST256p
	raw = mustMarshal(t, &legacypb.Claim{
		Version:   &version,
		ClaimType: &certType,
		Certificate: &legacypb.Certificate{
			Version:   &certVersion,
			KeyType:   &keyType,
			PublicKey: []byte{0x01, 0x02},
		},
	})
	m, status = Decode(raw)
	if status != MetaOK || m == nil {
		t.Fatalf("certificate status = %v", status)
	}
	if len(m.Sources) != 0 {
		t.Errorf("certificate sources = %+v, want none", m.Sources)
	}
}

// TestDecodeLegacyJSON pins the early JSON form: content hashes come from the
// sources object as hex strings, sdhash first. A JSON value without "ver" or
// with broken syntax is malformed.
func TestDecodeLegacyJSON(t *testing.T) {
	m, status := Decode([]byte(`{"ver": "0.0.3", "sources": {"lbry_sd_hash": "aabb", "hash": "ccdd"}}`))
	if status != MetaOK || m == nil {
		t.Fatalf("status = %v, meta = %+v", status, m)
	}
	want := []ValueSource{
		{Kind: sourceKindSDHash, Hash: "aabb"},
		{Kind: sourceKindHash, Hash: "ccdd"},
	}
	if len(m.Sources) != len(want) {
		t.Fatalf("sources = %+v, want %+v", m.Sources, want)
	}
	for i := range want {
		if m.Sources[i] != want[i] {
			t.Errorf("source %d = %+v, want %+v", i, m.Sources[i], want[i])
		}
	}

	if _, status := Decode([]byte(`{"broken":`)); status != MetaMalformed {
		t.Errorf("broken JSON status = %v", status)
	}
	if _, status := Decode([]byte(`{"sources": {"lbry_sd_hash": "aabb"}}`)); status != MetaMalformed {
		t.Errorf("missing ver status = %v", status)
	}
}

// TestDecodeMalformedUnknownAndNotAValue ports the reference status cases:
// garbage is malformed, empty is not-a-value, and a v2 message with common
// metadata but no type oneof is an unsupported version.
func TestDecodeMalformedUnknownAndNotAValue(t *testing.T) {
	if _, status := Decode([]byte{0xff, 0xff, 0xff}); status != MetaMalformed {
		t.Errorf("garbage status = %v", status)
	}
	if _, status := Decode(nil); status != MetaNotAValue {
		t.Errorf("empty status = %v", status)
	}
	m, status := Decode(mustMarshal(t, &pb.Claim{Title: "mystery"}))
	if status != MetaUnsupportedVersion || m == nil || len(m.Sources) != 0 {
		t.Errorf("unknown oneof: status = %v meta = %+v", status, m)
	}
}

func TestMetaStatusStrings(t *testing.T) {
	for s, want := range map[MetaStatus]string{
		MetaOK:                 "ok",
		MetaUnsupportedVersion: "unsupported_version",
		MetaMalformed:          "malformed",
		MetaNotAValue:          "not_a_value",
	} {
		if s.String() != want {
			t.Errorf("String() = %q, want %q", s.String(), want)
		}
	}
}

// wrapEnvelope lays metadata out the way the chain carries modern claim
// values: a one-byte format version, then for signed a 20-byte channel claim
// ID and a 64-byte signature before the protobuf metadata (spec.lbry.com
// "Signing"). Filler bytes stand in for the ID and signature; Decode reads
// only their layout.
func wrapEnvelope(meta []byte, signed bool) []byte {
	out := make([]byte, 0, signedHeaderSize+len(meta))
	if signed {
		out = append(out, valueVersionSigned)
		out = append(out, bytes.Repeat([]byte{0xab}, 20)...)
		out = append(out, bytes.Repeat([]byte{0xcd}, 64)...)
	} else {
		out = append(out, valueVersionUnsigned)
	}
	return append(out, meta...)
}

// TestDecodeEnvelopeSignedUnsigned pins that both envelope versions decode the
// v2 metadata they wrap. These cases fail against code without envelope
// routing: a value starting with 0x01 or 0x00 cannot be parsed as protobuf,
// so the pre-fix decoder reported malformed for every channel-signed claim.
func TestDecodeEnvelopeSignedUnsigned(t *testing.T) {
	meta := mustMarshal(t, &pb.Claim{
		Type: &pb.Claim_Stream{Stream: &pb.Stream{
			Source: &pb.Source{SdHash: []byte{4, 5}, Hash: []byte{1, 2, 3}},
		}},
	})
	want := []ValueSource{
		{Kind: sourceKindSDHash, Hash: "0405"},
		{Kind: sourceKindHash, Hash: "010203"},
	}
	for _, tc := range []struct {
		name  string
		value []byte
	}{
		{"signed", wrapEnvelope(meta, true)},
		{"unsigned", wrapEnvelope(meta, false)},
	} {
		m, status := Decode(tc.value)
		if status != MetaOK || m == nil {
			t.Errorf("%s: status = %v, meta = %+v", tc.name, status, m)
			continue
		}
		if len(m.Sources) != len(want) {
			t.Errorf("%s: sources = %+v, want %+v", tc.name, m.Sources, want)
			continue
		}
		for i := range want {
			if m.Sources[i] != want[i] {
				t.Errorf("%s: source %d = %+v, want %+v", tc.name, i, m.Sources[i], want[i])
			}
		}
	}
}

// TestDecodeEnvelopeDegenerate pins the statuses of malformed envelope shapes:
// a truncated signed header is malformed, and an empty envelope body -- the
// shape support dummy values have -- stays malformed as it was before
// envelopes were understood. Both cases pass without envelope routing too;
// they guard against changing those statuses, not against the fix.
func TestDecodeEnvelopeDegenerate(t *testing.T) {
	truncated := append([]byte{valueVersionSigned}, make([]byte, 10)...)
	if _, status := Decode(truncated); status != MetaMalformed {
		t.Errorf("truncated signed header: status = %v", status)
	}
	if _, status := Decode(wrapEnvelope(nil, true)); status != MetaMalformed {
		t.Errorf("empty envelope body: status = %v", status)
	}
}

// realSignedPost is a channel-signed claim value from the chain: height
// 2249098, txid 2ca7d1d4822b5121e6b412f486ee8796fbad261bcdad21e0bde39afd39a3bd75,
// vout 0, claim_name "post", claim_id
// c8d79495ae701ca056a22af9c8b2989899effae4, fetched from mempool.lbry.org
// during format verification. It pins that the envelope layout above is what
// the chain actually carries.
const realSignedPost = "0176c69837b1fb7e9cf793f5194b11d918d37b8a85" +
	"a43b9d7adc7d09fcd0607caf51fc3431c608e9aa3b38a4d1977b83d78501" +
	"a570238234b47f4e7a9b12b643e4f7be6eeec462012ed3c6e4200522bea2b" +
	"94dd2dd0a8c010a7e0a30de4c1e40154d570716d0eb81ed10ee1976bfbb32" +
	"b47bff76e9d3c74032c1b27ec21225c384605067e1114d7a4e2adf891207" +
	"706f73742e6d641808220d746578742f6d61726b646f776e32304d29c384" +
	"22eee4c73253e32c0b7b86551d97360d9827291874b5702968fb27ae5eb8" +
	"9f758839e6e61311990ec5f688151a044e6f6e6528abd89fd90642077465" +
	"7374313233520062020801"

// TestDecodeRealSignedStreamValue decodes that real value: the embedded v2
// metadata declares the stream's sdhash and generic hash, in
// sdhash-then-hash order. Fails without envelope routing (malformed), which
// is the silent drop channel-signed claims suffered before this fix.
func TestDecodeRealSignedStreamValue(t *testing.T) {
	value, err := hex.DecodeString(realSignedPost)
	if err != nil {
		t.Fatal(err)
	}
	m, status := Decode(value)
	if status != MetaOK || m == nil {
		t.Fatalf("status = %v, meta = %+v", status, m)
	}
	want := []ValueSource{
		{Kind: sourceKindSDHash, Hash: "4d29c38422eee4c73253e32c0b7b86551d97360d9827291874b5702968fb27ae5eb89f758839e6e61311990ec5f68815"},
		{Kind: sourceKindHash, Hash: "de4c1e40154d570716d0eb81ed10ee1976bfbb32b47bff76e9d3c74032c1b27ec21225c384605067e1114d7a4e2adf89"},
	}
	if len(m.Sources) != len(want) {
		t.Fatalf("sources = %+v, want %+v", m.Sources, want)
	}
	for i := range want {
		if m.Sources[i] != want[i] {
			t.Errorf("source %d = %+v, want %+v", i, m.Sources[i], want[i])
		}
	}
}
