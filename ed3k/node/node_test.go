package node

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/transfer"
)

func testNode(t *testing.T, index bool) (*Node, kad.Contact) {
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
	address, err := endpoint.UDP(pc.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{NetworkName: "runtime-test", Index: index}
	if index {
		cfg.Address4 = address
	}
	n, err := Start(pc, key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n, kad.Contact{ID: key.NodeID(), Endpoint: address}
}

func TestRelayIntroducesAuthenticatedDownload(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	_, relay := testNode(t, true)
	target, targetAddr := testNode(t, false)
	initiator, _ := testNode(t, false)
	if err := target.ReserveRelay(ctx, relay); err != nil {
		t.Fatal(err)
	}
	direct, err := initiator.Punch(ctx, relay, targetAddr.ID)
	if err != nil {
		t.Fatal(err)
	}
	if direct.PeerNodeID() != targetAddr.ID || direct.PeerNodeID() == relay.ID {
		t.Fatal("rendezvous did not establish a direct authenticated session")
	}
	data := bytes.Repeat([]byte("test data"), filehash.BlockSize/8)
	file, err := transfer.IndexFile(bytes.NewReader(data), int64(len(data)), "relay test")
	if err != nil {
		t.Fatal(err)
	}
	target.Share(file)
	var got bytes.Buffer
	if err := initiator.Download(ctx, targetAddr, file.Root(), file.Size(), &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, got.Bytes()) {
		t.Fatal("transfer did not produce the indexed file")
	}
}

func TestNodeReusesDialForCoreKad(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, addr := testNode(t, true)
	client, _ := testNode(t, false)
	first, err := client.Connect(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	second, err := client.Connect(ctx, addr)
	if err != nil || first != second {
		t.Fatalf("connection was not reused: %v", err)
	}
	target := kad.ID{9}
	if err := first.Request(ctx, &wire.KadRequest{Target: target[:], Kind: wire.Kind_SOURCE, Search: &wire.Query{}}, &wire.KadAnswer{}, true); err != nil {
		t.Fatal(err)
	}
}

func TestBootstrapKeepsOnlyAuthenticatedSeed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, seed := testNode(t, true)
	client, self := testNode(t, false)
	results, err := client.Bootstrap(ctx, []kad.Contact{self, seed, seed})
	if err != nil || len(results[0].Seeds) != 1 || results[0].Seeds[0] != seed || len(results[1].Seeds) != 0 {
		t.Fatalf("bootstrap v4 %+v v6 %+v: %v", results[0], results[1], err)
	}
}
