package kad

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"slices"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"lukechampine.com/blake3"

	"mymule/ed3k/identity"
	wire "mymule/ed3k/proto"
)

const maxSignedSize = 1024

var ErrRecord = errors.New("ed3k kad: invalid signed record")

func signatureInput(kind wire.Kind, target ID, body []byte) []byte {
	out := append([]byte("ed3k v1 record"), byte(kind))
	out = append(out, target[:]...)
	return append(out, body...)
}

// SignRecord signs a locally published keyword or note record. Expiry policy
// for publishers is set by the caller.
func SignRecord(key *identity.NodeKey, kind wire.Kind, target ID, level uint8, record *wire.Record) (*wire.Signed, error) {
	if key == nil || !recordContent(kind, target, level, record) {
		return nil, ErrRecord
	}
	body, err := (proto.MarshalOptions{Deterministic: true}).Marshal(record)
	if err != nil {
		return nil, ErrRecord
	}
	sig, err := key.Signer().Sign(nil, signatureInput(kind, target, body), crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	signed := &wire.Signed{Body: body, Sigs: []*wire.Signature{{Alg: 1, Sig: sig}}}
	if proto.Size(signed) > maxSignedSize {
		return nil, ErrRecord
	}
	return signed, nil
}

// CheckSignedWire bounds the original encoding of a Signed, excluding the
// answer's key index but including unknown fields and nonminimal encodings.
func CheckSignedWire(body []byte) error {
	var size int
	for len(body) > 0 {
		number, typ, n := protowire.ConsumeTag(body)
		if n < 0 {
			return ErrRecord
		}
		field := protowire.ConsumeFieldValue(number, typ, body[n:])
		if field < 0 {
			return ErrRecord
		}
		if number != 2 || typ != protowire.VarintType {
			size += n + field
		}
		if size > maxSignedSize {
			return ErrRecord
		}
		if number == 3 && typ == protowire.BytesType {
			raw, _ := protowire.ConsumeBytes(body[n:])
			if !validAlgorithmEncoding(raw) {
				return ErrRecord
			}
		}
		body = body[n+field:]
	}
	return nil
}

func validAlgorithmEncoding(body []byte) bool {
	for len(body) > 0 {
		number, typ, n := protowire.ConsumeTag(body)
		if n < 0 {
			return false
		}
		body = body[n:]
		field := protowire.ConsumeFieldValue(number, typ, body)
		if field < 0 {
			return false
		}
		if number == 1 && typ == protowire.VarintType {
			alg, _ := protowire.ConsumeVarint(body)
			if alg > 1<<32-1 {
				return false
			}
		}
		body = body[field:]
	}
	return true
}

// An openedRecord is a Signed whose record passed every check but its
// signatures.
type openedRecord struct {
	kind   wire.Kind
	pub    ed25519.PublicKey
	record *wire.Record
	// signed is the envelope to keep: unknown metadata stripped, the original
	// body and every algorithm's signature preserved.
	signed *wire.Signed
	key    recordKey
	content
}

// openSigned checks the bytes, content, target and expiry of a signed record
// of any version-1 kind. Its signatures are left to verify, the costly part,
// so limits and copies already held come first (review K27).
func openSigned(pub ed25519.PublicKey, kind wire.Kind, target ID, level uint8, signed *wire.Signed, named bool, now time.Time, storing bool) (*openedRecord, error) {
	if signed == nil || len(pub) != ed25519.PublicKeySize || len(signed.Body) > maxSignedSize {
		return nil, ErrRecord
	}
	clean := &wire.Signed{Body: slices.Clone(signed.Body)}
	for _, sig := range signed.Sigs {
		if sig == nil || len(sig.Sig) > maxSignedSize {
			return nil, ErrRecord
		}
		clean.Sigs = append(clean.Sigs, &wire.Signature{Alg: sig.Alg, Sig: slices.Clone(sig.Sig)})
		if proto.Size(clean) > maxSignedSize {
			return nil, ErrRecord
		}
	}
	if _, ok := ed25519Of(clean.Sigs); !ok {
		return nil, ErrRecord
	}
	record := new(wire.Record)
	if err := (proto.UnmarshalOptions{RecursionLimit: 30}).Unmarshal(clean.Body, record); err != nil {
		return nil, ErrRecord
	}
	if storing {
		if record.Expires <= uint64(now.Unix()) || !atMostAhead(record.Expires, now, ruleOf(kind).lifetime+time.Hour) {
			return nil, ErrRecord
		}
	} else if record.Expires <= uint64(now.Add(-time.Hour).Unix()) {
		return nil, ErrRecord
	}
	c, ok := checkContent(pub, kind, target, level, record, named, now)
	if !ok {
		return nil, ErrRecord
	}
	key, ok := signedKey(kind, [32]byte(pub), record)
	if !ok {
		return nil, ErrRecord
	}
	return &openedRecord{kind: kind, pub: pub, record: record, signed: clean, key: key, content: c}, nil
}

// verify checks the record's signature and those inside it.
func (o *openedRecord) verify() error {
	if !(sigCheck{o.pub, signatureInput(o.kind, o.covers, o.signed.Body), o.signed.Sigs}).ok() ||
		slices.ContainsFunc(o.checks, func(c sigCheck) bool { return !c.ok() }) {
		return ErrRecord
	}
	return nil
}

// VerifyRecord checks bytes, signatures, content and expiry of a signed
// record. The returned envelope strips unknown metadata but preserves the
// original signed body and all accepted algorithms. The signatures are
// verified last, after every cheaper check (review K27).
func VerifyRecord(pub ed25519.PublicKey, kind wire.Kind, target ID, level uint8, signed *wire.Signed, now time.Time, storing bool) (*wire.Record, *wire.Signed, error) {
	opened, err := openSigned(pub, kind, target, level, signed, true, now, storing)
	if err != nil {
		return nil, nil, err
	}
	if err := opened.verify(); err != nil {
		return nil, nil, err
	}
	return opened.record, opened.signed, nil
}

// emptyRoot is BLAKE3(""), the only root of a file of size 0 (§7.1).
var emptyRoot = blake3.Sum256(nil)

// recordContent checks the content of a KEYWORD or NOTE record. A keyword
// record of size 0 needs the root of the empty input (review K49).
func recordContent(kind wire.Kind, target ID, level uint8, record *wire.Record) bool {
	if record == nil {
		return false
	}
	switch kind {
	case wire.Kind_KEYWORD:
		file := record.File
		if record.Note != nil || file == nil || len(file.Root) != 32 || (len(file.Ed2K) != 0 && len(file.Ed2K) != 16) ||
			len(file.Name) == 0 || len(file.Name) > 255 || !utf8.ValidString(file.Name) ||
			len(file.Artist) > 128 || len(file.Album) > 128 || len(file.Title) > 128 || len(file.Codec) > 32 || level > 15 ||
			file.Size == 0 && [32]byte(file.Root) != emptyRoot {
			return false
		}
		return slices.ContainsFunc(Keywords(file.Name), func(word string) bool { return KeywordTarget(word, level) == target })
	case wire.Kind_NOTE:
		note := record.Note
		return record.File == nil && note != nil && note.Rating <= 5 && len(note.Text) <= 512 &&
			len(note.Nick) <= 64 && utf8.ValidString(note.Text) && utf8.ValidString(note.Nick)
	default:
		return false
	}
}
