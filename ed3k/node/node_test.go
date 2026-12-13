package node

import (
	"bytes"
	"context"
	"net"
	"os"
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

func TestResumeMixedSources(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	a, first := testNode(t, false)
	b, second := testNode(t, false)
	data := bytes.Repeat([]byte("abcd"), filehash.PieceSize/4+100)
	full, err := transfer.IndexFile(bytes.NewReader(data), int64(len(data)), "file")
	if err != nil {
		t.Fatal(err)
	}
	// The first two blocks can only be obtained from the staging file
	// and the legacy reader. Their network copies are deliberately corrupt.
	remote := bytes.Clone(data)
	clear(remote[:2*filehash.BlockSize])
	part, err := full.Partial(bytes.NewReader(remote), []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	a.Share(part)
	part, err = full.Partial(bytes.NewReader(remote), []byte{2})
	if err != nil {
		t.Fatal(err)
	}
	b.Share(part)
	dst, err := os.CreateTemp(t.TempDir(), "resume")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if _, err = dst.Write(data[:filehash.BlockSize]); err != nil {
		t.Fatal(err)
	}
	legacy := bytes.Clone(data[:3*filehash.BlockSize])
	clear(legacy[2*filehash.BlockSize:])
	if err := client.Resume(ctx, []kad.Contact{first, second}, full.Root(), full.Size(), dst, bytes.NewReader(legacy)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(data))
	if _, err := dst.ReadAt(got, 0); err != nil || !bytes.Equal(got, data) {
		t.Fatal("wrong file", err)
	}
}

func TestSourceDiscoveryByIndex(t *testing.T) {
	_, index := testNode(t, true)
	client, _ := testNode(t, false)
	sender, source := testNode(t, false)
	sender.config.Indexes = []kad.Contact{index}
	client.config.Indexes = []kad.Contact{index}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	data := []byte("file from index")
	file, err := transfer.IndexFile(bytes.NewReader(data), int64(len(data)), "a")
	if err != nil {
		t.Fatal(err)
	}
	sender.Share(file)
	if err = sender.Announce(ctx, file.Root()); err != nil {
		t.Fatal(err)
	}
	contacts, err := client.Sources(ctx, file.Root())
	if err != nil || len(contacts) != 1 || contacts[0] != source {
		t.Fatal(contacts, err)
	}
	dst, err := os.CreateTemp(t.TempDir(), "file")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if err = client.Resume(ctx, nil, file.Root(), file.Size(), dst, nil); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(data))
	if _, err = dst.ReadAt(got, 0); err != nil || !bytes.Equal(got, data) {
		t.Fatal(err)
	}
}

func TestVerifiedRelayInSourceRecord(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, index := testNode(t, true)
	client, _ := testNode(t, false)
	sender, source := testNode(t, false)
	sender.config.Indexes = []kad.Contact{index}
	client.config.Indexes = []kad.Contact{index}
	sender.maintainRelays(ctx, make(map[kad.Contact]time.Time))
	root := filehash.Digest{1}
	if err := sender.Announce(ctx, root); err != nil {
		t.Fatal(err)
	}
	_, routes, err := client.discover(ctx, root)
	if err != nil || len(routes) != 1 || routes[0].target != source.ID || routes[0].via != index {
		t.Fatal(routes, err)
	}
	s, err := client.Punch(ctx, routes[0].via, routes[0].target)
	if err != nil || s.PeerNodeID() != source.ID {
		t.Fatal(err)
	}
}

func TestSearchSignedName(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, index := testNode(t, true)
	client, _ := testNode(t, false)
	sender, _ := testNode(t, false)
	sender.config.Indexes = []kad.Contact{index}
	client.config.Indexes = []kad.Contact{index}
	file, err := transfer.IndexFile(bytes.NewReader([]byte("abcd")), 4, "Straße.ﬁnal.txt")
	if err != nil {
		t.Fatal(err)
	}
	sender.Share(file)
	if err = sender.Announce(ctx, file.Root()); err != nil {
		t.Fatal(err)
	}
	if hits, err := client.Search(ctx, "strasse"); err != nil || len(hits) != 0 {
		t.Fatal("unrequested name announcement", err)
	}
	if err = sender.PublishName(ctx, file.Root()); err != nil {
		t.Fatal(err)
	}
	hits, err := client.Search(ctx, "STRASSE final")
	if err != nil || len(hits) != 1 || filehash.Digest(hits[0].Root) != file.Root() || [16]byte(hits[0].Ed2K) != file.ED2K() {
		t.Fatal(hits, err)
	}
	if hits, err = client.Search(ctx, "strasse otro"); err != nil || len(hits) != 0 {
		t.Fatal(hits, err)
	}
}
