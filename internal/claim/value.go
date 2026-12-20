package claim

import (
	"bytes"
	"encoding/hex"
	"encoding/json"

	"github.com/golang/protobuf/proto"
	legacypb "github.com/lbryio/types/v1/go"
	pb "github.com/lbryio/types/v2/go"
)

// Content hash kinds on the wire. Kinds keep equal hex strings from different
// namespaces apart when views group claims by content.
const (
	sourceKindSDHash     = "sdhash"
	sourceKindHash       = "hash"
	sourceKindBTInfohash = "btinfohash"
)

// ValueSource is one content hash a claim value declares, with the kind of
// that hash: sourceKindSDHash is LBRY's own short-content hash, sourceKindHash
// is the generic source-hash field, and sourceKindBTInfohash is a torrent
// infohash. Hash is hex-encoded.
type ValueSource struct {
	Kind string `json:"kind"`
	Hash string `json:"hash"`
}

// MetaStatus reports how a claim value was decoded. An empty value is not an
// error: claim supports carry no value.
type MetaStatus uint8

const (
	MetaOK MetaStatus = iota
	MetaUnsupportedVersion
	MetaMalformed
	MetaNotAValue
)

func (s MetaStatus) String() string {
	switch s {
	case MetaOK:
		return "ok"
	case MetaUnsupportedVersion:
		return "unsupported_version"
	case MetaMalformed:
		return "malformed"
	default:
		return "not_a_value"
	}
}

// ValueMeta is the part of a decoded claim value the archive reads today: the
// content sources the claim declares, in sdhash-then-hash-then-infohash order.
// Title, description, tags, and stream kind are deliberately left out --
// nothing reads them yet; add a field when a consumer asks for it.
type ValueMeta struct {
	Sources []ValueSource
}

// Decode tries the legacy JSON form first, then the legacy v1 protobuf wrapper,
// then the current v2 message. The v1 wrapper is tried before v2 because its
// required varint fields 1 and 2 are wire-type incompatible with the v2 message
// fields: a v2 value cannot satisfy both checks, and trying v1 after v2 would
// misread a legacy Stream (field 3) as a v2 collection. An empty value is not
// an error: claim supports carry no value.
func Decode(value []byte) (*ValueMeta, MetaStatus) {
	if len(value) == 0 {
		return nil, MetaNotAValue
	}

	// Early LBRY values are JSON metadata, not protobuf; the legacy schema
	// carried "ver".
	if trimmed := bytes.TrimSpace(value); len(trimmed) > 0 && trimmed[0] == '{' {
		return decodeLegacyJSON(trimmed)
	}

	var v1 legacypb.Claim
	if err := proto.Unmarshal(value, &v1); err == nil &&
		v1.GetVersion() != legacypb.Claim_UNKNOWN_VERSION &&
		v1.GetClaimType() != legacypb.Claim_UNKNOWN_CLAIM_TYPE {
		if m := fromV1(&v1); m != nil {
			return m, MetaOK
		}
	}

	var v2 pb.Claim
	if err := proto.Unmarshal(value, &v2); err == nil {
		if v2.GetType() != nil {
			return fromV2(&v2), MetaOK
		}
		if v2.GetTitle() != "" || v2.GetDescription() != "" || len(v2.GetTags()) > 0 {
			return &ValueMeta{}, MetaUnsupportedVersion
		}
	}
	return nil, MetaMalformed
}

type legacyJSON struct {
	Ver     string `json:"ver"`
	Sources struct {
		Hash   string `json:"hash"`
		SDHash string `json:"lbry_sd_hash"`
	} `json:"sources"`
}

// decodeLegacyJSON reads the early JSON claim form. Only the content sources
// are read, so the claim type is not branched on here: a legacy value that is
// not a stream leaves sources empty either way.
func decodeLegacyJSON(value []byte) (*ValueMeta, MetaStatus) {
	var in legacyJSON
	if err := json.Unmarshal(value, &in); err != nil {
		return nil, MetaMalformed
	}
	if in.Ver == "" {
		return nil, MetaMalformed
	}
	m := &ValueMeta{}
	m.Sources = appendHex(m.Sources, sourceKindSDHash, in.Sources.SDHash)
	m.Sources = appendHex(m.Sources, sourceKindHash, in.Sources.Hash)
	return m, MetaOK
}

// fromV1 reads the legacy protobuf wrapper. Only stream sources carry content
// hashes; a certificate declares none. An unhandled claim type returns nil so
// the caller can try the v2 form.
func fromV1(c *legacypb.Claim) *ValueMeta {
	m := &ValueMeta{}
	switch c.GetClaimType() {
	case legacypb.Claim_streamType:
		s := c.GetStream().GetSource()
		if s == nil {
			return m
		}
		// The v1 source type is binary for content purposes: the LBRY short
		// hash or a generic hash. Other v1 source types fall into the generic
		// kind, as the reference decoder did.
		if s.GetSourceType() == legacypb.Source_lbry_sd_hash {
			m.Sources = appendHash(m.Sources, sourceKindSDHash, s.GetSource())
		} else {
			m.Sources = appendHash(m.Sources, sourceKindHash, s.GetSource())
		}
	case legacypb.Claim_certificateType:
		return m
	default:
		return nil
	}
	return m
}

// fromV2 reads the current claim message. Only stream sources carry content
// hashes; channel covers and thumbnails are metadata images, not the claim's
// content, and nothing reads them yet, so they declare none here.
func fromV2(c *pb.Claim) *ValueMeta {
	m := &ValueMeta{}
	if t, ok := c.GetType().(*pb.Claim_Stream); ok {
		s := t.Stream.GetSource()
		if s == nil {
			return m
		}
		m.Sources = appendHash(m.Sources, sourceKindSDHash, s.GetSdHash())
		m.Sources = appendHash(m.Sources, sourceKindHash, s.GetHash())
		m.Sources = appendHash(m.Sources, sourceKindBTInfohash, s.GetBtInfohash())
	}
	return m
}

func appendHash(refs []ValueSource, kind string, raw []byte) []ValueSource {
	if len(raw) == 0 {
		return refs
	}
	return append(refs, ValueSource{Kind: kind, Hash: hex.EncodeToString(raw)})
}

func appendHex(refs []ValueSource, kind, s string) []ValueSource {
	if s == "" {
		return refs
	}
	return append(refs, ValueSource{Kind: kind, Hash: s})
}
