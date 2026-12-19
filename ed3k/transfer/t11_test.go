package transfer

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	"mymule/ed3k/internal/checkpoint"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// t11Setup connects a downloader to a real Uploader so that its connection
// can lose to a duplicate (§4.6): the downloader dials the uploader, whose
// node then "restarts" on a second socket with the same key and dials back.
// The tie rule keeps the uploader's new connection; the downloader's lost
// session names it through Kept.
type t11Setup struct {
	old      *protocol.Session // downloader → uploader, loses
	accepted chan *protocol.Session
	listener *protocol.Listener
	key      *identity.NodeKey // the uploader's
	peer     [identity.NodeIDSize]byte
	u        *Uploader
}

func newT11(t *testing.T, ctx context.Context, u *Uploader) *t11Setup {
	t.Helper()
	keyed := func(key *identity.NodeKey) *transport.Transport {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		tr, err := transport.NewTransport(pc, key, transport.Config{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tr.Close() })
		return tr
	}
	lower, _ := identity.GenerateNodeKey()
	higher, _ := identity.GenerateNodeKey()
	if l, h := lower.NodeID(), higher.NodeID(); bytes.Compare(l[:], h[:]) > 0 {
		lower, higher = higher, lower
	}
	// The downloader has the higher ID, so the uploader's dial wins.
	down := keyed(higher)
	dl, err := protocol.Listen(down, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dl.Close() })
	x := &t11Setup{accepted: make(chan *protocol.Session, 4), listener: dl, key: lower, peer: higher.NodeID(), u: u}
	go func() {
		for {
			s, err := dl.Accept(ctx)
			if err != nil {
				return
			}
			x.accepted <- s
		}
	}()
	up := keyed(lower)
	ul, err := protocol.Listen(up, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ul.Close() })
	go func() {
		s, err := ul.Accept(ctx)
		if err == nil {
			s.Serve(ctx, nil, u.Handler(s))
		}
	}()
	if x.old, err = protocol.Dial(ctx, down, ul.Addr().(*net.UDPAddr), lower.NodeID(), nil); err != nil {
		t.Fatal(err)
	}
	return x
}

// restart makes the uploader dial back from a new socket and waits until
// the downloader's old session lost. It returns the uploader's side of the
// new connection.
func (x *t11Setup) restart(t *testing.T, ctx context.Context) *protocol.Session {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	tr, err := transport.NewTransport(pc, x.key, transport.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	fresh, err := protocol.Dial(ctx, tr, x.listener.Addr().(*net.UDPAddr), x.peer, nil)
	if err != nil {
		t.Fatal(err)
	}
	go fresh.Serve(ctx, nil, x.u.Handler(fresh))
	select {
	case <-x.old.Superseded():
	case <-ctx.Done():
		t.Fatal("old connection never lost")
	}
	return fresh
}

func t11Downloader() *Downloader {
	d, _ := NewDownloader(checkpoint.File{}, false)
	d.Moved = func(ctx context.Context, old *protocol.Session) (*protocol.Session, error) { return old.Kept(ctx) }
	return d
}

// hookWriter calls each before writing block i.
type hookWriter struct {
	w    io.Writer
	n    int
	each func(i int)
}

func (h *hookWriter) Write(p []byte) (int, error) {
	h.each(h.n)
	h.n++
	return h.w.Write(p)
}

// T11 end to end, slot: a file stream holding a slot moves to the kept
// connection; the real Uploader keeps the slot and its turn on the new
// stream, puts nobody in the queue, and closes the old stream.
func TestT11SlotSurvivesMove(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	data := make([]byte, 8*filehash.BlockSize+11)
	for i := range data {
		data[i] = byte(i % 253)
	}
	f := sharedOf(t, data)
	u := NewUploader(1, false)
	u.Share(f)
	x := newT11(t, ctx, u)
	var turns []*turn
	var sessions []*protocol.Session
	var fresh *protocol.Session
	var dst bytes.Buffer
	hook := &hookWriter{w: &dst, each: func(i int) {
		u.mu.Lock()
		o := u.owners[x.peer]
		if o != nil {
			turns, sessions = append(turns, o.turn), append(sessions, o.session)
		}
		if len(u.waiting) != 0 || !u.active[x.peer] {
			t.Error("slot or queue changed", u.waiting, u.active)
		}
		u.mu.Unlock()
		if i == 0 {
			fresh = x.restart(t, ctx)
		}
	}}
	if err := t11Downloader().Download(ctx, x.old, f.Root(), f.Size(), hook); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dst.Bytes(), data) {
		t.Fatal("moved download differs")
	}
	moved := false
	for i, tr := range turns {
		if tr == nil || tr != turns[0] {
			t.Fatal("turn not kept across the move", i)
		}
		moved = moved || sessions[i] == fresh
	}
	if !moved {
		t.Fatal("no block came over the kept connection")
	}
}

// T11 end to end, queue: a connected queued downloader moves to the kept
// connection; the real Uploader keeps its rank, counts no switch, closes
// the old stream, and grants the slot on the new one.
func TestT11RankSurvivesMove(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	u := NewUploader(1, false)
	u.Share(f)
	holder := uploadID{peer: nodeID{9}}
	u.mu.Lock()
	u.active[holder.peer] = true
	u.mu.Unlock()
	x := newT11(t, ctx, u)
	var dst bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- t11Downloader().Download(ctx, x.old, f.Root(), f.Size(), &dst) }()
	var first *owner
	waitFor(t, ctx, u, "queued connected", func() bool {
		first = u.owners[x.peer]
		return first != nil && len(u.waiting) == 1 && u.waiting[0].id.peer == x.peer
	})
	fresh := x.restart(t, ctx)
	waitFor(t, ctx, u, "moved", func() bool {
		o := u.owners[x.peer]
		return o != nil && o.session == fresh
	})
	u.mu.Lock()
	if len(u.waiting) != 1 || u.waiting[0].id.peer != x.peer || !u.waiting[0].switched.IsZero() {
		u.mu.Unlock()
		t.Fatal("rank lost or the move counted as a switch", u.waiting)
	}
	u.mu.Unlock()
	select {
	case <-first.stream.Context().Done():
	case <-ctx.Done():
		t.Fatal("uploader kept the old stream open")
	}
	u.release(holder)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dst.Bytes(), wholeFile(f)) {
		t.Fatal("moved download differs")
	}
}
