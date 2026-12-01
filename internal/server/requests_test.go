package server

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"mymule/internal/ed2k"
	"mymule/internal/proto"
)

// scriptServer accepts one connection, logs it in with id and the TCP
// flags, then hands it to script; dial connects a Conn to it.
func scriptServer(t *testing.T, id, flags uint32, script func(c net.Conn)) *Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if p, err := proto.ReadPacket(c); err != nil || p.Opcode != proto.OpLoginRequest {
			t.Errorf("expected login, got %+v %v", p, err)
			return
		}
		var w proto.Writer
		w.U32(id)
		w.U32(flags)
		c.Write((&proto.Packet{Proto: proto.ProtoEDonkey, Opcode: proto.OpIDChange, Payload: w.B}).Encode())
		script(c)
	}()
	addr := ln.Addr().(*net.TCPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, Info{IP: addr.IP, Port: uint16(addr.Port)}, Config{Nick: "test", Port: 4662})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// offered is one file of an OP_OFFERFILES packet, as the server reads it.
type offered struct {
	hash ed2k.Hash
	id   uint32
	port uint16
	tags proto.TagList
}

func readOffers(t *testing.T, p *proto.Packet) []offered {
	t.Helper()
	if p.Opcode != proto.OpOfferFiles {
		t.Fatalf("opcode 0x%02x, want offer files", p.Opcode)
	}
	r := proto.NewReader(p.Payload)
	n := int(r.U32())
	var out []offered
	for i := 0; i < n && r.Err() == nil; i++ {
		var o offered
		copy(o.hash[:], r.Bytes(16))
		o.id, o.port = r.U32(), r.U16()
		tags, err := r.ReadTags(int(r.U32()))
		if err != nil {
			t.Fatal(err)
		}
		o.tags = tags
		out = append(out, o)
	}
	if r.Err() != nil || r.Len() != 0 {
		t.Fatalf("offer packet: %v, %d bytes left", r.Err(), r.Len())
	}
	return out
}

// Shared files are offered as the server can take them: with the special
// complete/partial IDs and compressed to a server that compresses, with
// our address otherwise; files over 4 GB only to servers that take them,
// with the high half of the size; at most maxOffered at once.
func TestOfferFiles(t *testing.T) {
	small := Offer{Hash: ed2k.Hash{1}, Name: "a.mkv", Size: 1000, Type: "Video", Complete: true}
	part := Offer{Hash: ed2k.Hash{2}, Name: "b.iso", Size: 2000}
	big := Offer{Hash: ed2k.Hash{3}, Name: "c.iso", Size: 5 << 30, Complete: true}

	for _, tc := range []struct {
		name  string
		id    uint32
		flags uint32
		check func(t *testing.T, got []offered)
	}{
		{"modern server", 0x02000000, SrvTCPCompression | SrvTCPLargeFiles, func(t *testing.T, got []offered) {
			if len(got) != 3 {
				t.Fatalf("%d offered", len(got))
			}
			if got[0].id != 0xFBFBFBFB || got[0].port != 0xFBFB || got[1].id != 0xFCFCFCFC || got[1].port != 0xFCFC {
				t.Fatalf("complete/partial IDs: %+v %+v", got[0], got[1])
			}
			if got[0].tags.Str(proto.FTFileName) != "a.mkv" || got[0].tags.Int(proto.FTFileSize) != 1000 || got[0].tags.Str(proto.FTFileType) != "Video" {
				t.Fatalf("tags %v", got[0].tags)
			}
			if lo, hi := got[2].tags.Int(proto.FTFileSize), got[2].tags.Int(proto.FTFileSizeHi); hi<<32|lo != 5<<30 {
				t.Fatalf("big file size %d", hi<<32|lo)
			}
		}},
		{"old server, HighID", 0x02000000, 0, func(t *testing.T, got []offered) {
			if len(got) != 2 {
				t.Fatalf("%d offered: a file over 4 GB to a server that cannot take it", len(got))
			}
			if got[0].id != 0x02000000 || got[0].port != 4662 {
				t.Fatalf("our address: %+v", got[0])
			}
		}},
		{"old server, LowID", 5, 0, func(t *testing.T, got []offered) {
			if len(got) != 2 || got[0].id != 0 || got[0].port != 0 {
				t.Fatalf("LowID offer: %+v", got)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan *proto.Packet, 1)
			c := scriptServer(t, tc.id, tc.flags, func(c net.Conn) {
				p, err := proto.ReadPacket(c)
				if err != nil {
					t.Error(err)
				}
				got <- p
			})
			waitStatus(t, c, tc.id)
			if err := c.OfferFiles([]Offer{small, part, big}); err != nil {
				t.Fatal(err)
			}
			tc.check(t, readOffers(t, <-got))
		})
	}

	// Many files: capped, and compressed when the server compresses.
	var many []Offer
	for i := range maxOffered + 50 {
		many = append(many, Offer{Hash: ed2k.Hash{byte(i), byte(i >> 8)}, Name: "file.avi", Size: 700 << 20, Complete: true})
	}
	got := make(chan *proto.Packet, 1)
	raw := make(chan byte, 1)
	c := scriptServer(t, 0x02000000, SrvTCPCompression, func(c net.Conn) {
		var seen bytes.Buffer
		p, err := proto.ReadPacket(io.TeeReader(c, &seen))
		if err != nil {
			t.Error(err)
		}
		raw <- seen.Bytes()[0]
		got <- p
	})
	waitStatus(t, c, 0x02000000)
	if err := c.OfferFiles(many); err != nil {
		t.Fatal(err)
	}
	if b := <-raw; b != proto.ProtoPacked {
		t.Errorf("a large offer sent as 0x%02x, not compressed", b)
	}
	if n := len(readOffers(t, <-got)); n != maxOffered {
		t.Fatalf("%d offered, want %d", n, maxOffered)
	}
}

// waitStatus waits until the login's ID has been taken.
func waitStatus(t *testing.T, c *Conn, id uint32) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for c.Status().ClientID != id {
		if time.Now().After(deadline) {
			t.Fatalf("ID %d, want %d", c.Status().ClientID, id)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The server list, a callback request and the next page of a search go
// out and come back as the server says them.
func TestServerRequests(t *testing.T) {
	c := scriptServer(t, 0x02000000, 0, func(c net.Conn) {
		// Server list.
		if p, err := proto.ReadPacket(c); err != nil || p.Opcode != proto.OpGetServerList {
			t.Errorf("expected server list request, got %+v %v", p, err)
			return
		}
		var w proto.Writer
		w.U8(2)
		w.U32(0x04030201)
		w.U16(4661)
		w.U32(0x08070605)
		w.U16(4242)
		c.Write((&proto.Packet{Proto: proto.ProtoEDonkey, Opcode: proto.OpServerList, Payload: w.B}).Encode())

		// Callback request.
		if p, err := proto.ReadPacket(c); err != nil || p.Opcode != proto.OpCallbackRequest || !bytes.Equal(p.Payload, []byte{7, 0, 0, 0}) {
			t.Errorf("expected callback request for 7, got %+v %v", p, err)
			return
		}

		// More results.
		if p, err := proto.ReadPacket(c); err != nil || p.Opcode != proto.OpQueryMoreResult {
			t.Errorf("expected more results, got %+v %v", p, err)
			return
		}
		w = proto.Writer{}
		w.U32(1)
		w.Bytes(bytes.Repeat([]byte{0xCD}, 16))
		w.U32(0)
		w.U16(0)
		w.U32(2)
		w.WriteTag(proto.StrTag(proto.FTFileName, "next.iso"))
		w.WriteTag(proto.IntTag(proto.FTFileSize, 4096))
		c.Write((&proto.Packet{Proto: proto.ProtoEDonkey, Opcode: proto.OpSearchResult, Payload: w.B}).Encode())
		time.Sleep(200 * time.Millisecond)
	})
	waitStatus(t, c, 0x02000000)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	list, err := c.GetServerList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Port != 4661 || list[1].Port != 4242 || list[0].IP.String() != "1.2.3.4" {
		t.Fatalf("server list %+v", list)
	}
	if err := c.RequestCallback(7); err != nil {
		t.Fatal(err)
	}
	res, _, err := c.QueryMore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Name != "next.iso" || res[0].Size != 4096 {
		t.Fatalf("more results %+v", res)
	}
	if l := res[0].Link(); l.Name != "next.iso" || l.Size != 4096 || l.Hash != (ed2k.Hash{0xCD, 0xCD, 0xCD, 0xCD, 0xCD, 0xCD, 0xCD, 0xCD, 0xCD, 0xCD, 0xCD, 0xCD, 0xCD, 0xCD, 0xCD, 0xCD}) {
		t.Fatalf("link %+v", l)
	}
}

// Search queries with every kind of condition encode to what eD2K servers
// read: keywords joined with AND, then type, extension and size limits.
func TestQueryEncodeConditions(t *testing.T) {
	q := Query{Keywords: "foo", Type: "Video", Extension: "mkv", MinSize: 1 << 20, MaxSize: 5 << 30}
	b, err := q.encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{[]byte("foo"), []byte("Video"), []byte("mkv")} {
		if !bytes.Contains(b, want) {
			t.Errorf("%q missing in % x", want, b)
		}
	}
	// AND(foo, AND(type, AND(ext, AND(min, max)))): each AND is 0x00 0x00
	// before its first operand; the 5 GB limit needs a 64-bit number.
	if !bytes.HasPrefix(b, []byte{0, 0, seString}) {
		t.Errorf("not AND then the keyword first: % x", b[:3])
	}
	if bytes.Count(b, []byte{0, 0, seMetaStr}) != 2 || !bytes.Contains(b, []byte{seNumeric64}) {
		t.Errorf("conditions: % x", b)
	}
	if _, err := (Query{}).encode(); err == nil {
		t.Error("an empty query was encoded")
	}
	for _, ft := range []string{"", "audio", "video", "image", "program", "document", "archive", "cdimage"} {
		if _, err := ParseFileType(ft); err != nil {
			t.Errorf("file type %q: %v", ft, err)
		}
	}
	if _, err := ParseFileType("nonsense"); err == nil {
		t.Error("an unknown file type was taken")
	}
}
