package claim

import (
	"bytes"
	"encoding/hex"
	"encoding/json"

	"github.com/golang/protobuf/proto"
	legacypb "github.com/lbryio/types/v1/go"
	pb "github.com/lbryio/types/v2/go"

	"go.lumeweb.com/lbry-claimer/internal/chain"
)

// Content hash kinds on the wire. Kinds keep equal hex strings from different
// namespaces apart when views group claims by content.
const (
	sourceKindSDHash     = "sdhash"
	sourceKindHash       = "hash"
	sourceKindBTInfohash = "btinfohash"
)

// Format-version envelope markers leading modern claim values (spec.lbry.com
// "Signing"). Version 0x01 is a channel signature: a 20-byte channel claim ID
// and a 64-byte signature follow the version byte, then the protobuf metadata.
// Version 0x00 carries no signature. Neither marker can start a protobuf
// message: both encode field number 0, which does not exist.
const (
	valueVersionUnsigned = 0x00
	valueVersionSigned   = 0x01

	// channelIDSize is the channel claim ID's width inside a signed envelope:
	// 20 raw bytes between the version byte and the signature.
	channelIDSize = 20

	// signedHeaderSize is the version byte + channel claim ID + signature.
	signedHeaderSize = 1 + channelIDSize + 64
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
// content sources the claim declares, in sdhash-then-hash-then-infohash order,
// plus the claim title and its tags, and for signed values the channel claim
// ID whose key signed it. Tags exist only from the v2 era onward; the JSON and
// legacy v1 forms carry no tag field. Description and stream kind are still
// left out -- nothing reads them yet; add a field when a consumer asks for it.
type ValueMeta struct {
	Sources []ValueSource
	Title   string
	Tags    []string

	// URI is the verbatim source URL string when a v2 claim carries one in
	// its stream source: an opaque locator such as ipfs://... stored exactly
	// as decoded, with no scheme parsing, case folding, or normalization. The
	// view layer decides what to do with it. Older forms have no such column
	// and carry none.
	URI string

	// ChannelID is the display-order hex claim ID of the channel whose key
	// signed this value: the envelope's channel claim ID reversed to match
	// event rows and lbcd's ClaimID.String(). It records the claimed linkage;
	// verifying the signature against the channel's public key is not this
	// decoder's job. Only signed envelopes carry it -- they exist from about
	// height 600k onward; every earlier form carries none.
	ChannelID string
}

// Decode reads every form the chain carries a claim value in: the early JSON
// metadata, the bare legacy v1 protobuf wrapper, the bare v2 message, and the
// modern format-version envelope wrapping v2 metadata with an optional channel
// signature. The v1 wrapper is tried before v2 because its required varint
// fields 1 and 2 are wire-type incompatible with the v2 message fields: a v2
// value cannot satisfy both checks, and trying v1 after v2 would misread a
// legacy Stream (field 3) as a v2 collection. An empty value is not an error:
// claim supports carry no value.
func Decode(value []byte) (*ValueMeta, MetaStatus) {
	if len(value) == 0 {
		return nil, MetaNotAValue
	}

	// Early LBRY values are JSON metadata, not protobuf; the legacy schema
	// carried "ver".
	if trimmed := bytes.TrimSpace(value); len(trimmed) > 0 && trimmed[0] == '{' {
		return decodeLegacyJSON(trimmed)
	}

	// Modern values lead with a one-byte format version before the v2 metadata.
	// Neither marker can start a protobuf message -- both encode field number
	// 0 -- so routing on it is unambiguous.
	switch value[0] {
	case valueVersionUnsigned:
		return decodeEnvelope(value[1:])
	case valueVersionSigned:
		if len(value) < signedHeaderSize {
			return nil, MetaMalformed
		}
		m, status := decodeEnvelope(value[signedHeaderSize:])
		if m != nil {
			// The envelope's channel claim ID is internal-order bytes; surface it
			// in display order so it matches event rows and lbcd IDs. The linkage
			// is what the envelope claims -- verifying the signature against the
			// channel's public key is not this decoder's job.
			m.ChannelID = chain.DisplayID(value[1 : 1+channelIDSize])
		}
		return m, status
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
		return v2Result(&v2)
	}
	return nil, MetaMalformed
}

// v2Result reads a parsed v2 message: a known type oneof carries content, and
// recognizable metadata without a type is an unsupported version. Otherwise
// the value is malformed.
func v2Result(c *pb.Claim) (*ValueMeta, MetaStatus) {
	if c.GetType() != nil {
		return fromV2(c), MetaOK
	}
	if c.GetTitle() != "" || c.GetDescription() != "" || len(c.GetTags()) > 0 {
		return &ValueMeta{}, MetaUnsupportedVersion
	}
	return nil, MetaMalformed
}

// decodeEnvelope reads the v2 metadata inside a format-version envelope. An
// empty envelope body -- the shape support dummy values have -- decodes as
// malformed, the status it received before envelopes were understood.
func decodeEnvelope(meta []byte) (*ValueMeta, MetaStatus) {
	var v2 pb.Claim
	if err := proto.Unmarshal(meta, &v2); err == nil {
		return v2Result(&v2)
	}
	return nil, MetaMalformed
}

type legacyJSON struct {
	Ver     string `json:"ver"`
	Title   string `json:"title"`
	Sources struct {
		Hash   string `json:"hash"`
		SDHash string `json:"lbry_sd_hash"`
	} `json:"sources"`
}

// decodeLegacyJSON reads the early JSON claim form: content sources and title.
// The claim type is not branched on here, so a legacy value that is not a
// stream leaves sources empty either way. There is no tag field in this form.
func decodeLegacyJSON(value []byte) (*ValueMeta, MetaStatus) {
	var in legacyJSON
	if err := json.Unmarshal(value, &in); err != nil {
		return nil, MetaMalformed
	}
	if in.Ver == "" {
		return nil, MetaMalformed
	}
	m := &ValueMeta{Title: in.Title}
	m.Sources = appendHex(m.Sources, sourceKindSDHash, in.Sources.SDHash)
	m.Sources = appendHex(m.Sources, sourceKindHash, in.Sources.Hash)
	return m, MetaOK
}

// fromV1 reads the legacy protobuf wrapper. Stream values carry their title on
// metadata; only stream sources carry content hashes, and a certificate
// declares neither. An unhandled claim type returns nil so the caller can try
// the v2 form.
func fromV1(c *legacypb.Claim) *ValueMeta {
	m := &ValueMeta{}
	switch c.GetClaimType() {
	case legacypb.Claim_streamType:
		// The legacy wrapper carries the title on stream metadata; the form has
		// no tag field in any shape.
		if md := c.GetStream().GetMetadata(); md != nil {
			m.Title = md.GetTitle()
		}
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

// fromV2 reads the current claim message: the claim's title and tags on every
// type, and stream sources for content hashes. Channel covers and thumbnails
// are metadata images, not the claim's content, and nothing reads them yet, so
// they declare none here.
func fromV2(c *pb.Claim) *ValueMeta {
	m := &ValueMeta{Title: c.GetTitle(), Tags: c.GetTags()}
	if t, ok := c.GetType().(*pb.Claim_Stream); ok {
		s := t.Stream.GetSource()
		if s == nil {
			return m
		}
		m.Sources = appendHash(m.Sources, sourceKindSDHash, s.GetSdHash())
		m.Sources = appendHash(m.Sources, sourceKindHash, s.GetHash())
		m.Sources = appendHash(m.Sources, sourceKindBTInfohash, s.GetBtInfohash())
		m.URI = s.GetUrl()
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
