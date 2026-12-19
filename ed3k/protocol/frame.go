// Package protocol implements ed3k/1 message framing and exchanges (§5).
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// MaxBodySize is the size limit both on the wire and after decompression.
const MaxBodySize = 1 << 20

var (
	// ErrHeader indicates an unparseable header. The connection must close with PROTOCOL.
	ErrHeader = errors.New("ed3k: invalid frame header")
	// ErrMalformed indicates a complete header followed by an invalid or short body.
	ErrMalformed = errors.New("ed3k: malformed frame body")
	// ErrUnsupported indicates an unsupported message type or zstd dictionary.
	ErrUnsupported = errors.New("ed3k: unsupported message")
)

// Frame is one complete frame. Decode verifies and unmarshals its body on
// demand so an unsupported type can be discarded without decompressing it.
type Frame struct {
	Type       Type
	compressed bool
	body       []byte
	account    *bodyReader // the connection's room for body; nil outside a session
}

// release returns the frame's room in its connection's body budget.
func (f Frame) release() { f.account.done() }

// bodyChunk is the first allocation for a frame body. More memory is
// allocated only as the peer's bytes arrive, at most doubling each time, so
// a header declaring 1 MiB costs nothing until its body is sent (§5.2).
const bodyChunk = 16 << 10

// ReadFrame consumes exactly one frame. It preserves any following raw bytes
// and returns io.EOF at a clean frame boundary. On a body error it still
// returns the type read from the header.
func ReadFrame(r io.Reader) (Frame, error) { return readFrame(r, nil, nil) }

// readFrame accounts the body's buffer in budget, when set; cancel must
// make r's pending and later Reads fail, for when an older exchange needs
// the room (see connBodyBudget). It never waits for room. A frame read
// without error keeps its room until the caller calls release.
func readFrame(r io.Reader, budget *bodyBudget, cancel func()) (Frame, error) {
	tag, err := readVarint(r)
	if err != nil {
		return Frame{}, err
	}
	length, err := readVarint(r)
	if err == io.EOF {
		return Frame{}, ErrHeader
	}
	if err != nil {
		return Frame{}, err
	}
	if length > MaxBodySize {
		return Frame{}, ErrHeader
	}
	f := Frame{Type: Type(tag >> 1), compressed: tag&1 != 0}
	if stream, ok := r.(interface{ ReceiveFINRemaining() (int64, bool) }); ok {
		if remaining, known := stream.ReceiveFINRemaining(); known && int64(length) > remaining {
			return f, ErrMalformed
		}
	}
	var account *bodyReader
	if budget != nil && length != 0 {
		account = budget.start(cancel)
	}
	f.body, err = readBody(r, int(length), account)
	if given := account.finish(); err == nil && given {
		err = ErrBodyBudget
	}
	if err != nil {
		f.body = nil
		given := account.givenUp()
		account.done()
		if given {
			return f, ErrBodyBudget
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return f, ErrMalformed
		}
		return f, err
	}
	f.account = account
	return f, nil
}

// readBody never reads past n bytes and grows its buffer only when full,
// claiming each allocation from account first.
func readBody(r io.Reader, n int, account *bodyReader) ([]byte, error) {
	first := min(n, bodyChunk)
	if err := account.grow(first); err != nil {
		return nil, err
	}
	body := make([]byte, 0, first)
	for len(body) < n {
		if len(body) == cap(body) {
			size := min(n, 2*cap(body))
			if err := account.grow(size - cap(body)); err != nil {
				return nil, err
			}
			grown := make([]byte, len(body), size)
			copy(grown, body)
			body = grown
		}
		read, err := r.Read(body[len(body):cap(body)])
		body = body[:len(body)+read]
		if err != nil && len(body) < n {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	return body, nil
}

func readVarint(r io.Reader) (value uint64, err error) {
	var b [1]byte
	for n := 0; n < binary.MaxVarintLen64; n++ {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			if err == io.EOF && n != 0 {
				err = ErrHeader
			}
			return 0, err
		}
		if n == binary.MaxVarintLen64-1 && b[0] > 1 {
			return 0, ErrHeader
		}
		value |= uint64(b[0]&0x7f) << (7 * n)
		if b[0] < 0x80 {
			return value, nil
		}
	}
	return 0, ErrHeader
}

// Decode verifies the frame body and decodes it as the supplied message type.
func (f Frame) Decode(m proto.Message) error {
	return f.DecodeChecked(m, nil)
}

// DecodeChecked also lets a caller inspect the original, decompressed protobuf
// bytes for rules that depend on the wire encoding. The callback must treat
// the bytes as read-only.
func (f Frame) DecodeChecked(m proto.Message, check func([]byte) error) error {
	if t := TypeOf(m); t == 0 || f.Type != t {
		return fmt.Errorf("%w: frame type %d", ErrUnsupported, f.Type)
	}
	body := f.body
	if f.compressed {
		var err error
		body, err = decompressBody(body)
		if err != nil {
			return err
		}
		// The decoded message holds about as much as the decompressed
		// body: it counts until the exchange is done (review W3).
		if err := f.account.grow(len(body)); err != nil {
			return err
		}
	}
	if err := (proto.UnmarshalOptions{RecursionLimit: 100}).Unmarshal(body, m); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	// The Go protobuf decoder truncates 32-bit varints silently. Check the
	// original encoded values before the message enters the session.
	if err := checkRanges(m.ProtoReflect().Descriptor(), body); err != nil {
		return err
	}
	if check != nil {
		return check(body)
	}
	return nil
}

// checkRanges rejects a varint outside its field's type (§0: the type states
// the range a reader accepts): uint32 at or above 2^32, int32, sint32 and enum
// values outside int32, in the message, its packed lists and sub-messages,
// map entries included. Unknown fields are left to the message's document.
// The body already passed Unmarshal, which bounds the nesting depth.
func checkRanges(md protoreflect.MessageDescriptor, body []byte) error {
	for len(body) != 0 {
		num, typ, n := protowire.ConsumeTag(body)
		if n < 0 {
			return ErrMalformed
		}
		body = body[n:]
		n = protowire.ConsumeFieldValue(num, typ, body)
		if n < 0 {
			return ErrMalformed
		}
		value := body[:n]
		body = body[n:]
		fd := md.Fields().ByNumber(num)
		if fd == nil {
			continue
		}
		switch typ {
		case protowire.VarintType:
			v, _ := protowire.ConsumeVarint(value)
			if !varintInRange(fd.Kind(), v) {
				return ErrMalformed
			}
		case protowire.BytesType:
			inner, _ := protowire.ConsumeBytes(value)
			switch {
			case fd.Message() != nil:
				if err := checkRanges(fd.Message(), inner); err != nil {
					return err
				}
			case fd.IsList() && narrowVarint(fd.Kind()):
				for len(inner) != 0 { // packed list of a narrow varint type
					v, m := protowire.ConsumeVarint(inner)
					if m < 0 {
						return ErrMalformed
					}
					if !varintInRange(fd.Kind(), v) {
						return ErrMalformed
					}
					inner = inner[m:]
				}
			}
		}
	}
	return nil
}

// narrowVarint reports a varint kind whose range is below 64 bits (review
// F12: the enum and int32 kinds accept MaxUint64, read as -1, so a test on
// that value cannot tell them).
func narrowVarint(kind protoreflect.Kind) bool {
	switch kind {
	case protoreflect.Uint32Kind, protoreflect.Int32Kind, protoreflect.EnumKind, protoreflect.Sint32Kind:
		return true
	}
	return false
}

func varintInRange(kind protoreflect.Kind, v uint64) bool {
	switch kind {
	case protoreflect.Uint32Kind:
		return v <= math.MaxUint32
	case protoreflect.Int32Kind, protoreflect.EnumKind:
		return int64(v) >= math.MinInt32 && int64(v) <= math.MaxInt32
	case protoreflect.Sint32Kind:
		d := protowire.DecodeZigZag(v)
		return d >= math.MinInt32 && d <= math.MaxInt32
	}
	return true
}

// WriteFrame writes a message and its prefix. Set allowCompression to false
// for messages that carry secrets alongside third-party content.
func WriteFrame(w io.Writer, m proto.Message, allowCompression bool) error {
	t := TypeOf(m)
	if t == 0 {
		return ErrUnsupported
	}
	if proto.Size(m) > MaxBodySize {
		return ErrMalformed
	}
	body, err := proto.Marshal(m)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	tag := uint64(t) << 1
	if allowCompression && len(body) >= 64 {
		compressed, err := compressBody(body)
		if err != nil {
			return err
		}
		if len(compressed) < len(body) {
			body, tag = compressed, tag|1
		}
	}
	var prefix [2 * binary.MaxVarintLen64]byte
	header := binary.AppendUvarint(prefix[:0], tag)
	header = binary.AppendUvarint(header, uint64(len(body)))
	// One write keeps a small message and its header together on the stream.
	frame := append(header, body...)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}
