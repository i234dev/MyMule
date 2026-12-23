package transfer

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

func TestQueueRotationAndIdentity(t *testing.T) {
	u := NewUploader(1, false)
	file, err := IndexFile(bytes.NewReader([]byte("x")), 1, "x")
	if err != nil {
		t.Fatal(err)
	}
	u.Share(file)
	a := uploadID{root: file.Root()}
	b := a
	b.peer[0] = 1
	host := netip.MustParseAddr("8.8.8.8")
	now := time.Now()
	if _, rank, code := u.assign(a, host, now); rank != 0 || code != 0 {
		t.Fatal(rank, code)
	}
	if _, rank, code := u.assign(b, host, now); rank != 1 || code != 0 {
		t.Fatal(rank, code)
	}
	if u.turnOver(time.Second, 17<<20) || u.turnOver(time.Minute, 15<<20) || !u.turnOver(time.Minute, 16<<20) || !u.turnOver(time.Hour, 0) {
		t.Fatal("turn boundaries")
	}
	// X3: a queued downloader may come back from another address, within
	// the per-host bound of the new one.
	other := netip.MustParseAddr("1.1.1.1")
	for i := range 16 {
		u.waiting = append(u.waiting, waitingUpload{id: uploadID{peer: nodeID{2, byte(i)}}, address: other, expires: now.Add(time.Hour)})
	}
	if _, _, code := u.assign(b, other, now); code != wire.Error_BUSY || u.waiting[0].address != host {
		t.Fatal("address switched without validating queue limits")
	}
	u.waiting = u.waiting[:1]
	if _, rank, code := u.assign(b, other, now); rank != 1 || code != 0 || u.waiting[0].address != other {
		t.Fatal("queued downloader refused at a new address", rank, code)
	}
	delete(u.active, a.peer)
	if _, rank, code := u.assign(b, other, now.Add(30*time.Minute)); rank != 0 || code != 0 || len(u.waiting) != 0 {
		t.Fatal(rank, code)
	}
}

func TestConnectedWaiterReceivesReleasedSlot(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server, key := transferTransport(t)
	client, _ := transferTransport(t)
	listener, err := protocol.Listen(server, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dialed, err := protocol.Dial(ctx, client, listener.Addr().(*net.UDPAddr), key.NodeID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{1}, 262145)
	file, err := IndexFile(bytes.NewReader(data), int64(len(data)), "x")
	if err != nil {
		t.Fatal(err)
	}
	u := NewUploader(1, false)
	u.Share(file)
	id := uploadID{root: file.Root()}
	u.active[id.peer] = true
	served := make(chan error, 1)
	go func() { served <- incoming.ServeExchange(ctx, nil, u.Handler(incoming)) }()
	stream, err := dialed.OpenFile(ctx, &wire.FileRequest{Root: id.root[:]})
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	stream.SetDeadline(deadline)
	status := new(wire.FileStatus)
	if err = readMessage(stream, status); err != nil || status.GetRank() != 1 || status.GetRecheck() != 0 {
		t.Fatal(status, err)
	}
	if err := protocol.WriteFrame(stream, &wire.HashRequest{First: 0, Count: 2}, false); err != nil {
		t.Fatal(err)
	}
	proof := new(wire.HashAnswer)
	if err := readMessage(stream, proof); err != nil || len(proof.Cvs) != 64 {
		t.Fatal(err, "no proof while queued")
	}
	u.release(id)
	if err = readMessage(stream, status); err != nil || status.Rank == nil || status.GetRank() != 0 {
		t.Fatal(status, err)
	}
	if err = protocol.WriteFrame(stream, &wire.FileRequest{Done: true}, false); err != nil {
		t.Fatal(err)
	}
	if err = stream.Close(); err != nil {
		t.Fatal(err)
	}
	if err = readEnd(stream); err != nil {
		t.Fatal(err)
	}
	if err = <-served; err != nil {
		t.Fatal(err)
	}
}

func TestSlotSurvivesFileSwitch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server, key := transferTransport(t)
	client, _ := transferTransport(t)
	listener, err := protocol.Listen(server, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dialed, err := protocol.Dial(ctx, client, listener.Addr().(*net.UDPAddr), key.NodeID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	u := NewUploader(1, false)
	a, _ := IndexFile(bytes.NewReader([]byte("a")), 1, "a")
	b, _ := IndexFile(bytes.NewReader([]byte("b")), 1, "b")
	u.Share(a)
	u.Share(b)
	go incoming.Serve(ctx, nil, u.Handler(incoming))
	open := func(root [32]byte) *transport.Stream {
		s, err := dialed.OpenFile(ctx, &wire.FileRequest{Root: root[:]})
		if err != nil {
			t.Fatal(err)
		}
		deadline, _ := ctx.Deadline()
		s.SetDeadline(deadline)
		return s
	}
	first := open(a.Root())
	if err := readMessage(first, new(wire.FileStatus)); err != nil {
		t.Fatal(err)
	}
	id := incoming.PeerNodeID()
	// The uploader registers the owner once its FileStatus is written, so
	// the downloader can read it a moment earlier.
	for registered := false; !registered; {
		u.mu.Lock()
		registered = u.owners[id] != nil
		u.mu.Unlock()
		if ctx.Err() != nil {
			t.Fatal("no owner registered")
		}
		time.Sleep(time.Millisecond)
	}
	u.mu.Lock()
	original := u.owners[id].turn
	original.bytes.Store(777)
	u.mu.Unlock()
	missing := open([32]byte{})
	if err := readMessage(missing, new(wire.FileStatus)); err == nil {
		t.Fatal("missing share accepted")
	}
	missing.Close()
	second := open(b.Root())
	status := new(wire.FileStatus)
	if err := readMessage(second, status); err != nil || status.Name != "b" || status.GetRank() != 0 {
		t.Fatal(err, status)
	}
	if err := readEnd(first); err != nil {
		t.Fatal(err)
	}
	first.Close()
	u.mu.Lock()
	same := u.owners[id] != nil && u.owners[id].turn == original && u.owners[id].turn.bytes.Load() == 777 && len(u.active) == 1
	u.mu.Unlock()
	if !same {
		t.Fatal("lost turn")
	}
	if err := protocol.WriteFrame(second, &wire.FileRequest{Done: true}, false); err != nil {
		t.Fatal(err)
	}
	second.Close()
	if err := readEnd(second); err != nil {
		t.Fatal(err)
	}
}

func TestQueuedSwitchBudget(t *testing.T) {
	u := NewUploader(1, true)
	a, _ := IndexFile(bytes.NewReader([]byte("a")), 1, "a")
	b, _ := IndexFile(bytes.NewReader([]byte("b")), 1, "b")
	u.Share(a)
	u.Share(b)
	now := time.Now()
	host := netip.MustParseAddr("127.0.0.1")
	u.active[nodeID{9}] = true
	for i, root := range [][32]byte{a.Root(), b.Root(), a.Root()} {
		_, rank, code := u.assign(uploadID{root: root}, host, now)
		if i < 2 && (rank != 1 || code != 0) || i == 2 && code != wire.Error_BUSY {
			t.Fatal(i, rank, code)
		}
	}
	if len(u.waiting) != 1 || u.waiting[0].id.root != b.Root() {
		t.Fatal("request altered queue")
	}
}

func TestSlotOfferContinuesAsFileStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	server, key := transferTransport(t)
	client, _ := transferTransport(t)
	listener, err := protocol.Listen(server, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dialed, err := protocol.Dial(ctx, client, listener.Addr().(*net.UDPAddr), key.NodeID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	u := NewUploader(1, true)
	f, _ := IndexFile(bytes.NewReader([]byte("abcd")), 4, "file")
	u.Share(f)
	u.active[nodeID{77}] = true
	for i := range 16 {
		u.waiting = append(u.waiting, waitingUpload{id: uploadID{nodeID{byte(i)}, f.Root()}, expires: time.Now().Add(time.Hour)})
	}
	d := new(Downloader)
	go incoming.Serve(ctx, nil, u.Handler(incoming))
	go dialed.Serve(ctx, nil, func(ctx context.Context, s *transport.Stream, frame protocol.Frame) error {
		return d.Offer(ctx, dialed, s, frame)
	})
	go u.RunOffers(ctx, func(context.Context, nodeID, netip.AddrPort, []byte, []byte) (*protocol.Session, error) {
		return nil, context.Canceled
	})
	dst, err := os.CreateTemp(t.TempDir(), "dst")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	done := make(chan error, 1)
	go func() { done <- d.Assemble(ctx, []*protocol.Session{dialed}, f.Root(), 4, dst, nil) }()
	for {
		d.mu.Lock()
		pending := len(d.waiting) > 0
		d.mu.Unlock()
		if pending {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("not queued")
		case err := <-done:
			t.Fatal("premature return", err)
		case <-time.After(time.Millisecond):
		}
	}
	u.mu.Lock()
	u.waiting = u.waiting[16:]
	delete(u.active, nodeID{77})
	u.notify()
	u.mu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := dst.ReadAt(got, 0); err != nil || string(got) != "abcd" {
		t.Fatal(err, string(got))
	}
}

func TestQueueRelayBounds(t *testing.T) {
	o := new(owner)
	req := &wire.FileRequest{Relays4: bytes.Repeat([]byte{1}, 22*10), Relays6: bytes.Repeat([]byte{2}, 34*3)}
	if !o.updateRelays(req) || len(o.relays4) != 44 || len(o.relays6) != 68 {
		t.Fatal("relay list not bounded")
	}
	if o.updateRelays(&wire.FileRequest{Relays4: []byte{1}}) {
		t.Fatal("malformed list accepted")
	}
	if !o.updateRelays(&wire.FileRequest{Relays6: []byte{}}) || len(o.relays6) != 0 || len(o.relays4) != 44 {
		t.Fatal("absent or cleared list ignored")
	}
}
