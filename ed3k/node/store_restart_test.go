package node

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
)

// Review router 6, §10.3 Restart: a ROUTER keeps the records it holds over
// a restart.
func TestRouterKeepsRecords(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "store.dat")
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	start := func() (*Node, kad.Contact) {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		address, _ := endpoint.UDP(pc.LocalAddr())
		n, err := Start(pc, key, Config{NetworkName: "runtime-test", Address4: address, IndexPath: path})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		return n, kad.Contact{ID: key.NodeID(), Endpoint: address}
	}
	router, contact := start()
	client, _ := testNode(t, false)
	target := kad.ID{9, 9}
	stored, _, err := client.routing.Ask(ctx, &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: target[:], Store: &wire.Store{Source: &wire.Peer{}}}, contact, client.kadConnect())
	if err != nil || !stored.Responsible || resultAt(stored, 0) != wire.StoreResult_STORED {
		t.Fatal("store", stored, err)
	}
	if err := router.Close(); err != nil {
		t.Fatal(err)
	}
	_, contact = start()
	searcher, _ := testNode(t, false) // the publisher's connection went with the old socket
	found, _, err := searcher.routing.Ask(ctx, &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: target[:], Search: &wire.Query{}}, contact, searcher.kadConnect())
	if err != nil || len(found.Sources) != 1 || kad.ID(found.Sources[0].Id) != client.id {
		t.Fatal("record lost over the restart", found, err)
	}
}

// Review K48: an unreadable or damaged store file costs the records, not
// the start; the file is kept aside.
func TestDamagedStoreStartsEmpty(t *testing.T) {
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"empty": {}, "short": []byte("x"), "garbage": bytes.Repeat([]byte("garbage "), 100)} {
		path := filepath.Join(t.TempDir(), "store.dat")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		address, _ := endpoint.UDP(pc.LocalAddr())
		var warned error
		n, err := Start(pc, key, Config{NetworkName: "runtime-test", Address4: address, IndexPath: path, Warn: func(err error) { warned = err }})
		if err != nil {
			t.Fatal(name, err)
		}
		if warned == nil {
			t.Fatal(name, "no warning")
		}
		if kept, err := os.ReadFile(path + ".damaged"); err != nil || !bytes.Equal(kept, data) {
			t.Fatal(name, "file not kept aside", err)
		}
		if err := n.Close(); err != nil {
			t.Fatal(name, "saving afresh:", err)
		}
	}
}
