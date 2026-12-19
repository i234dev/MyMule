package node

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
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

func TestResumeWithSparseProofsOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	left, c1 := testNode(t, false)
	right, c2 := testNode(t, false)
	data := bytes.Repeat([]byte{123}, filehash.PieceSize+4097)
	size := uint64(len(data))
	tree, err := filehash.Build(bytes.NewReader(data), size)
	if err != nil {
		t.Fatal(err)
	}
	head, err := tree.Proof(0, 16)
	if err != nil {
		t.Fatal(err)
	}
	tail, err := tree.Proof(16, 1)
	if err != nil {
		t.Fatal(err)
	}
	f, err := transfer.PartialFromProofs(bytes.NewReader(data[:filehash.PieceSize]), tree.Root(), size, "head", map[uint64]*wire.HashAnswer{0: head})
	if err != nil {
		t.Fatal(err)
	}
	left.Share(f)
	last := bytes.Clone(data)
	clear(last[:filehash.PieceSize])
	f, err = transfer.PartialFromProofs(bytes.NewReader(last), tree.Root(), size, "tail", map[uint64]*wire.HashAnswer{1: tail})
	if err != nil {
		t.Fatal(err)
	}
	right.Share(f)
	dst, err := os.CreateTemp(t.TempDir(), "dst")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if err := client.Resume(ctx, []kad.Contact{c1, c2}, tree.Root(), size, dst, nil); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, size)
	if _, err := dst.ReadAt(got, 0); err != nil || !bytes.Equal(got, data) {
		t.Fatal(err)
	}
}

func TestCoexistenceRequiresAuthenticatedPeer(t *testing.T) {
	server, c := testNode(t, false)
	client, self := testNode(t, false)
	hash := identity.ED2KUserHash(c.ID)
	if client.PreferED3K(hash) {
		t.Fatal("unconfirmed hint displaced eD2K")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if !client.PreferED3K(hash) {
		t.Fatal("outbound peer not recognized")
	}
	for !server.PreferED3K(identity.ED2KUserHash(self.ID)) {
		select {
		case <-ctx.Done():
			t.Fatal("incoming peer not recognized")
		case <-time.After(time.Millisecond):
		}
	}
	if client.PreferED3K(identity.ED2KUserHash(self.ID)) {
		t.Fatal("matched another peer on same IP")
	}
	session.Close()
	select {
	case <-session.Context().Done():
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if client.PreferED3K(hash) {
		t.Fatal("did not restore fallback")
	}
}

// Review K19: the peer's live inbound connection carries our requests too
// (§4.6, §10.2), where a second dial would be refused.
func TestConnectReusesInbound(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a, aContact := testNode(t, false)
	b, bContact := testNode(t, false)
	if _, err := a.Connect(ctx, bContact); err != nil {
		t.Fatal(err)
	}
	var s *protocol.Session
	var err error
	for ctx.Err() == nil {
		if s, err = b.Connect(ctx, aContact); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond) // until b accepted a's connection
	}
	if err != nil || s.Initiated() || s.PeerNodeID() != aContact.ID {
		t.Fatal("inbound connection not used", err)
	}
	target := kad.ID{9}
	if err := s.Request(ctx, &wire.KadRequest{Target: target[:]}, &wire.KadAnswer{}, true); err != nil {
		t.Fatal(err)
	}
}

// Review K33: Connect reuses the connection the peer keeps with this node in
// that family whatever its remote address, the one the peer opened
// included (§4.6): no second connection is opened.
func TestConnectReusesPeerConnectionAnyAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a, aContact := testNode(t, false)
	b, bContact := testNode(t, false)
	if _, err := a.Connect(ctx, bContact); err != nil {
		t.Fatal(err)
	}
	other := aContact
	other.Endpoint = netip.AddrPortFrom(aContact.Endpoint.Addr(), aContact.Endpoint.Port()+1)
	for protocol.PeerSession(b.tr, aContact.ID, true) == nil {
		if ctx.Err() != nil {
			t.Fatal("peer's connection never accepted")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s, err := b.Connect(ctx, other)
	if err != nil || s.Initiated() {
		t.Fatal("peer's connection not reused", err)
	}
	if s.PeerNodeID() != aContact.ID {
		t.Fatal("wrong peer")
	}
}

// Review K32: seeds are dialled in parallel, so silent ones ahead in the
// list no longer eat the budget 5 s at a time before a live one is tried.
func TestBootstrapDialsSeedsInParallel(t *testing.T) {
	client, _ := testNode(t, false)
	_, live := testNode(t, false)
	var list []kad.Contact
	for i := range 7 {
		silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 1, byte(i+1))}) // one host each
		if err != nil {
			// macOS routes only the loopback addresses configured on lo0.
			t.Skip("needs 127.0.1.0/24 on loopback:", err)
		}
		t.Cleanup(func() { silent.Close() })
		ep, _ := endpoint.UDP(silent.LocalAddr())
		list = append(list, kad.Contact{ID: kad.ID{byte(i + 1)}, Endpoint: ep})
	}
	list = append(list, live)
	start := time.Now()
	result, _ := client.Bootstrap(t.Context(), list)
	if len(result[0].Seeds) != 1 || result[0].Seeds[0] != live {
		t.Fatal("live seed not found", result[0].Seeds)
	}
	if took := time.Since(start); took > 3*seedDialWait {
		t.Fatal("seed dials ran one after another:", took)
	}
}
