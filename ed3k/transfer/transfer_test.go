package transfer

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

func TestVerifiedTransferOverUDP(t *testing.T) {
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
	data := make([]byte, 2*filehash.BlockSize+49)
	for i := range data {
		data[i] = byte((i / 256) % 251)
	}
	shared, err := IndexFile(bytes.NewReader(data), int64(len(data)), "a.bin")
	if err != nil {
		t.Fatal(err)
	}
	uploader := NewUploader(1, false)
	uploader.Share(shared)
	served := make(chan error, 1)
	go func() { served <- incoming.ServeExchange(ctx, nil, uploader.Handler(incoming)) }()
	var dst bytes.Buffer
	if err := Download(ctx, dialed, shared.Root(), shared.Size(), &dst); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dst.Bytes(), data) {
		t.Fatal("the verified file differs")
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

func transferTransport(t *testing.T) (*transport.Transport, *identity.NodeKey) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := transport.NewTransport(pc, key, transport.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr, key
}
