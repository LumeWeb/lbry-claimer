package claim

import (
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
