package protocol

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	wire "mymule/ed3k/proto"
)

func unhex(t testing.TB, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestFrameBoundaries(t *testing.T) {
	msg := &wire.Block{Size: 4}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, msg, false); err != nil {
		t.Fatal(err)
	}
	buf.WriteString("data")
	frame, err := ReadFrame(&buf)
	if err != nil || frame.Type != TypeBlock {
		t.Fatalf("frame type %d: %v", frame.Type, err)
	}
	got := new(wire.Block)
	if err := frame.Decode(got); err != nil || !proto.Equal(got, msg) {
		t.Fatalf("decoded %v: %v", got, err)
	}
	if buf.String() != "data" {
		t.Fatalf("remaining = %q", buf.String())
	}

	for _, test := range []struct {
		name, encoded string
		want          error
	}{
		{"empty stream", "", io.EOF},
		{"tag interrupted", "80", ErrHeader},
		{"no length", "02", ErrHeader},
		{"length interrupted", "0280", ErrHeader},
		{"ten-byte nonminimal tag and length", "8280808080808080800080808080808080808000", nil},
		{"overflowing tag", "80808080808080808002", ErrHeader},
		{"eleven-byte tag", "8080808080808080808000", ErrHeader},
		{"two-byte type", "800100", nil},
		{"maximum length with no body", "02808040", ErrMalformed},
		{"length over limit", "02818040", ErrHeader},
		{"short body", "02020a", ErrMalformed},
	} {
		t.Run(test.name, func(t *testing.T) {
			frame, err := ReadFrame(bytes.NewReader(unhex(t, test.encoded)))
			if !errors.Is(err, test.want) {
				t.Fatalf("read type %d, got %v, want %v", frame.Type, err, test.want)
			}
		})
	}
}

type finishedHeader struct {
	*bytes.Reader
}

func (r finishedHeader) Read(p []byte) (int, error) {
	if r.Len() == 0 {
		panic("body read despite known final size")
	}
	return r.Reader.Read(p)
}

func (r finishedHeader) ReceiveFINRemaining() (int64, bool) { return 1, true }

func TestFrameChecksKnownFINBeforeBody(t *testing.T) {
	frame, err := ReadFrame(finishedHeader{bytes.NewReader([]byte{2, 8})})
	if !errors.Is(err, ErrMalformed) || frame.Type != TypeHello {
		t.Fatalf("type %d, error %v", frame.Type, err)
	}
}

func TestCommonMessageDecoding(t *testing.T) {
	for _, test := range []struct {
		encoded string
		msg     proto.Message
	}{
		{"0206308180808010", new(wire.Hello)}, // NAT = 2^32 + 1
		{"0406108180808010", new(wire.Error)}, // retry_after = 2^32 + 1
		{"02031201ff", new(wire.Hello)},       // invalid UTF-8 in agent
	} {
		frame, err := ReadFrame(bytes.NewReader(unhex(t, test.encoded)))
		if err != nil {
			t.Fatal(err)
		}
		if err := frame.Decode(test.msg); !errors.Is(err, ErrMalformed) {
			t.Fatalf("wire %s decoded with %v", test.encoded, err)
		}
	}

	msg := &wire.GwEvent{}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, msg, true); err != nil {
		t.Fatal(err)
	}
	if want := unhex(t, "820100"); !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("high type encoded as %x, want %x", buf.Bytes(), want)
	}
}

func TestZstdVectors(t *testing.T) {
	sample := []byte("ed3k test vector")
	for _, test := range []struct {
		name, encoded string
		body          []byte
		err           error
	}{
		// Official vectors §5.3 (testdata/vectors-v1.md).
		{"libzstd encoded", "0000bd0000806564336b207465737420766563746f720100daa47309", bytes.Repeat(sample, 8), nil},
		{"raw", "00008100006564336b207465737420766563746f72", sample, nil},
		{"RLE", "000003020061", bytes.Repeat([]byte("a"), 64), nil},
		{"FCS and checksum", "24108100006564336b207465737420766563746f72d4f3d754", sample, nil},
		{"explicit dictionary zero", "0100008100006564336b207465737420766563746f72", sample, nil},
		{"1 MiB window", "00508100006564336b207465737420766563746f72", sample, nil},
		{"standard magic", "28b52ffd00008100006564336b207465737420766563746f72", nil, ErrMalformed},
		{"2 MiB window", "00588100006564336b207465737420766563746f72", nil, ErrMalformed},
		{"unknown dictionary", "0100018100006564336b207465737420766563746f72", nil, ErrUnsupported},
		{"trailing byte", "00008100006564336b207465737420766563746f7200", nil, ErrMalformed},
		{"bad checksum", "24108100006564336b207465737420766563746f72d5f3d754", nil, ErrMalformed},
		{"output over 1 MiB", "0050" + strings.Repeat("02001061", 8) + "03001061", nil, ErrMalformed},
		// Additional framing boundaries.
		{"exactly 1 MiB", "0050" + strings.Repeat("02001061", 7) + "03001061", bytes.Repeat([]byte("a"), MaxBodySize), nil},
		{"declared FCS over limit", "a001001000010000", nil, ErrMalformed},
		{"wrong FCS", "20118100006564336b207465737420766563746f72", nil, ErrMalformed},
		{"two frames", "000003020061000003020061", nil, ErrMalformed},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := decompressBody(unhex(t, test.encoded))
			if !errors.Is(err, test.err) || !bytes.Equal(got, test.body) {
				t.Fatalf("decoded %d bytes with %v, want %d with %v", len(got), err, len(test.body), test.err)
			}
		})
	}
}

func TestZstdSendProfile(t *testing.T) {
	msg := &wire.Chat{Text: strings.Repeat("ed3k test vector", 30)}
	for _, allowed := range []bool{false, true} {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, msg, allowed); err != nil {
			t.Fatal(err)
		}
		frame, err := ReadFrame(&buf)
		if err != nil || frame.compressed != allowed {
			t.Fatalf("allowed %t, actual %t, error %v", allowed, frame.compressed, err)
		}
		if frame.compressed {
			var h zstd.Header
			if err := h.Decode(append([]byte(zstdMagic), frame.body...)); err != nil {
				t.Fatal(err)
			}
			if h.SingleSegment || h.HasFCS || h.HasCheckSum || h.DictionaryID != 0 || h.WindowSize > MaxBodySize {
				t.Fatalf("non-profile frame: %+v", h)
			}
			if len(frame.body) >= proto.Size(msg) {
				t.Fatal("sent a frame that did not shrink")
			}
		}
		got := new(wire.Chat)
		if err := frame.Decode(got); err != nil || !proto.Equal(got, msg) {
			t.Fatalf("chat round trip: %v", err)
		}
	}
}

func FuzzReadFrame(f *testing.F) {
	for _, seed := range []string{"", "0200", "0306000003020061", "030701000103020061", "02818040"} {
		f.Add(unhex(f, seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxBodySize+20 {
			return
		}
		r := bytes.NewReader(data)
		frame, err := ReadFrame(r)
		if err != nil || frame.Type != TypeHello {
			return
		}
		msg := new(wire.Hello)
		if err := frame.Decode(msg); err != nil {
			return
		}
		var out bytes.Buffer
		if err := WriteFrame(&out, msg, true); err != nil {
			t.Fatal(err)
		}
		roundTrip, err := ReadFrame(&out)
		if err != nil {
			t.Fatal(err)
		}
		got := new(wire.Hello)
		if err := roundTrip.Decode(got); err != nil || !proto.Equal(msg, got) || out.Len() != 0 {
			t.Fatalf("frame round trip: %v", err)
		}
	})
}

// Review F5: every 32-bit varint field is range checked, not only those of
// Hello and Error.
func TestVarintRangeInEveryMessage(t *testing.T) {
	big := protowire.AppendVarint(nil, 1<<32+1)
	field := func(num protowire.Number, typ protowire.Type, value []byte) []byte {
		return append(protowire.AppendTag(nil, num, typ), value...)
	}
	for _, test := range []struct {
		name string
		body []byte
		msg  proto.Message
	}{
		{"uint32", field(4, protowire.VarintType, big), new(wire.KadAnswer)},                                                          // load
		{"packed uint32", field(12, protowire.BytesType, protowire.AppendBytes(nil, append([]byte{1}, big...))), new(wire.KadAnswer)}, // sites
		{"unpacked uint32", field(12, protowire.VarintType, big), new(wire.KadAnswer)},
		{"enum", field(10, protowire.VarintType, big), new(wire.KadAnswer)},                                   // results
		{"packed enum", field(10, protowire.BytesType, protowire.AppendBytes(nil, big)), new(wire.KadAnswer)}, // review F12
		{"packed enum 2^31", field(10, protowire.BytesType, protowire.AppendBytes(nil, protowire.AppendVarint([]byte{1}, 1<<31))), new(wire.KadAnswer)},
		{"nested uint32", field(2, protowire.BytesType, protowire.AppendBytes(nil, field(5, protowire.VarintType, big))), new(wire.BrowseAnswer)}, // files[].sources
	} {
		t.Run(test.name, func(t *testing.T) {
			var buf bytes.Buffer
			tag := uint64(TypeOf(test.msg)) << 1
			buf.Write(protowire.AppendVarint(protowire.AppendVarint(nil, tag), uint64(len(test.body))))
			buf.Write(test.body)
			frame, err := ReadFrame(&buf)
			if err != nil {
				t.Fatal(err)
			}
			if err := frame.Decode(test.msg); !errors.Is(err, ErrMalformed) {
				t.Fatalf("decoded %v: %v", test.msg, err)
			}
		})
	}
	ok := &wire.KadAnswer{Load: 1<<32 - 1, Sites: []uint32{1<<32 - 1, 0}, Results: []wire.StoreResult{1, -1, 1<<31 - 1}}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, ok, false); err != nil {
		t.Fatal(err)
	}
	frame, err := ReadFrame(&buf)
	got := new(wire.KadAnswer)
	if err != nil || frame.Decode(got) != nil || !proto.Equal(got, ok) {
		t.Fatalf("in-range values: %v %v", got, err)
	}
}
