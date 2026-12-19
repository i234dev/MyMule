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

// VerifyRecord checks bytes, signatures, content and expiry for a core signed
// record. The returned envelope strips unknown metadata but preserves the
// original signed body and all accepted algorithms. The signatures are
// verified last, after every cheaper check (review K27).
func VerifyRecord(pub ed25519.PublicKey, kind wire.Kind, target ID, level uint8, signed *wire.Signed, now time.Time, storing bool) (*wire.Record, *wire.Signed, error) {
	if signed == nil || len(signed.Body) > maxSignedSize {
		return nil, nil, ErrRecord
	}
	clean := &wire.Signed{Body: slices.Clone(signed.Body)}
	algorithms := make(map[uint32]bool)
	var ed []byte
	for _, sig := range signed.Sigs {
		if sig == nil || sig.Alg == 0 || algorithms[sig.Alg] || len(sig.Sig) > maxSignedSize {
			return nil, nil, ErrRecord
		}
		algorithms[sig.Alg] = true
		clean.Sigs = append(clean.Sigs, &wire.Signature{Alg: sig.Alg, Sig: slices.Clone(sig.Sig)})
		if proto.Size(clean) > maxSignedSize {
			return nil, nil, ErrRecord
		}
		if sig.Alg == 1 {
			ed = sig.Sig
		}
	}
	if !algorithms[1] {
		return nil, nil, ErrRecord
	}
	record := new(wire.Record)
	if err := (proto.UnmarshalOptions{RecursionLimit: 30}).Unmarshal(clean.Body, record); err != nil ||
		!recordContent(kind, target, level, record) {
		return nil, nil, ErrRecord
	}
	if storing {
		if record.Expires <= uint64(now.Unix()) || record.Expires > uint64(now.Add(7*24*time.Hour+time.Hour).Unix()) {
			return nil, nil, ErrRecord
		}
	} else if record.Expires <= uint64(now.Add(-time.Hour).Unix()) {
		return nil, nil, ErrRecord
	}
	if identity.VerifyStrict(pub, signatureInput(kind, target, clean.Body), ed) != nil {
		return nil, nil, ErrRecord
	}
	return record, clean, nil
}

// heldKey names the record a Signed would replace, read from its body as
// sent, not yet verified: enough to compare it with the one held.
func heldKey(pub ed25519.PublicKey, kind wire.Kind, target ID, level uint8, signed *wire.Signed) (recordKey, bool) {
	if signed == nil || len(pub) != ed25519.PublicKeySize {
		return recordKey{}, false
	}
	key := recordKey{pub: [32]byte(pub)}
	if kind == wire.Kind_KEYWORD {
		record := new(wire.Record)
		if (proto.UnmarshalOptions{RecursionLimit: 30}).Unmarshal(signed.Body, record) != nil || len(record.GetFile().GetRoot()) != 32 {
			return recordKey{}, false
		}
		key.root = [32]byte(record.File.Root)
	}
	return key, true
}

func recordContent(kind wire.Kind, target ID, level uint8, record *wire.Record) bool {
	if record == nil {
		return false
	}
	switch kind {
	case wire.Kind_KEYWORD:
		file := record.File
		if record.Note != nil || file == nil || len(file.Root) != 32 || (len(file.Ed2K) != 0 && len(file.Ed2K) != 16) ||
			len(file.Name) == 0 || len(file.Name) > 255 || !utf8.ValidString(file.Name) ||
			len(file.Artist) > 128 || len(file.Album) > 128 || len(file.Title) > 128 || len(file.Codec) > 32 || level > 15 {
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
