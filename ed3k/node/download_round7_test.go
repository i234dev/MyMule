package node

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/transfer"
)

// Review D2: answers are taken in turn, one source of each storing node a
// round, so 100 false records of one node, asked in both families, leave
// the honest source of another among the first; a source has the relays
// of its several records in turn.
func TestAnswersTakenInTurn(t *testing.T) {
	n, _ := testNode(t, false)
	source := func(id kad.ID, port uint16) *wire.Peer {
		return &wire.Peer{Id: id[:], Ep4: endpoint.Append(nil, netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), port))}
	}
	relays := func(ids ...byte) (out []byte) {
		for _, id := range ids {
			out = append(out, bytes.Repeat([]byte{id}, 16)...)
			out = endpoint.Append(out, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 1, 1, id}), 1))
		}
		return out
	}
	from := func(id byte, peers ...*wire.Peer) kad.Result {
		return kad.Result{Contact: kad.Contact{ID: kad.ID{id}}, Answer: &wire.KadAnswer{Sources: peers}}
	}
	honest, relayed := kad.ID{0xaa}, kad.ID{0xbb}
	var false4, false6 []*wire.Peer
	for i := range 100 {
		false4 = append(false4, source(kad.ID{0xee, byte(i)}, uint16(i+1)))
		false6 = append(false6, source(kad.ID{0xef, byte(i)}, uint16(i+1)))
	}
	forged, true1 := source(relayed, 1), source(relayed, 2)
	forged.Relays4 = relays(1, 2)
	true1.Relays4 = relays(3, 4)
	true2 := source(relayed, 2)
	true2.Relays4 = relays(3, 4)
	false4 = append([]*wire.Peer{forged}, false4...)
	got := n.mergeAnswers([]kad.Result{from(1, false4...), from(1, false6...), from(2, true1, source(honest, 9)), from(3, true2)})
	at := slices.IndexFunc(got, func(p *sourcePeer) bool { return p.id == honest })
	if at < 0 || at > 2 {
		t.Fatal("honest source at", at)
	}
	if len(got) != 202 {
		t.Fatal(len(got), "sources, want every one")
	}
	if got[0].id != relayed || len(got[0].eps) != 2 || len(got[0].relays) != relaysPerPeer || got[0].relays[1].ID[0] != 3 {
		t.Fatal("records of one source not merged in turn", got[0])
	}
}

// Review D2: sources that fail make room for the next, so an honest source
// after more dead ones than are dialled at once is reached.
func TestResumeReachesSourceAfterDeadOnes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	server, contact := testNode(t, false)
	client.traversal.timing.direct = time.Second
	dead, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	ep, err := endpoint.UDP(dead.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	var sources []kad.Contact
	for i := range 2*dialledSources + 4 {
		sources = append(sources, kad.Contact{ID: kad.ID{0xee, byte(i)}, Endpoint: ep})
	}
	sources = append(sources, contact)
	data := []byte("behind the dead ones")
	file, err := transfer.IndexFile(bytes.NewReader(data), int64(len(data)), "file")
	if err != nil {
		t.Fatal(err)
	}
	server.Share(file)
	dst, err := os.CreateTemp(t.TempDir(), "dl")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if err := client.Resume(ctx, sources, file.Root(), file.Size(), dst, nil); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(data))
	if _, err := dst.ReadAt(got, 0); err != nil || !bytes.Equal(got, data) {
		t.Fatal("wrong file", err)
	}
	client.traversal.mu.Lock()
	defer client.traversal.mu.Unlock()
	if _, ok := client.traversal.routes[contact.ID]; !ok || len(client.traversal.routes) != 1 {
		t.Fatal("routes remembered:", len(client.traversal.routes))
	}
}

// Review Q3: sources known only by their relays have no endpoint to hand
// back. A Resume that searched for its sources hands none back, so that a
// caller resuming with SourcesKeptError.Sources searches again.
func TestKeptRelayOnlySourcesSearchedAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client, _ := testNode(t, false)
	client.traversal.budget.exemptPrivate = false
	client.traversal.timing.relayDial = 200 * time.Millisecond
	client.traversal.timing.direct = 200 * time.Millisecond
	var answer wire.KadAnswer
	answer.Responsible = true
	for i := range 10 {
		id, relay := kad.ID{0xee, byte(i)}, kad.ID{0xcc, byte(i)}
		p := &wire.Peer{Id: id[:], Relays4: endpoint.Append(relay[:], netip.MustParseAddrPort("127.0.0.2:9"))}
		if i%2 == 0 { // these have an endpoint, the others only the relay
			p.Ep4, p.Relays4 = endpoint.Append(nil, netip.MustParseAddrPort("127.0.0.3:9")), nil
		}
		answer.Sources = append(answer.Sources, p)
	}
	index, served := fakeIndexNode(t, func(*wire.KadRequest) (proto.Message, error) { return &answer, nil })
	client.config.Indexes = []kad.Contact{index}
	dst, err := os.CreateTemp(t.TempDir(), "dl")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	var sources []kad.Contact
	for round := range int32(2) {
		err := client.Resume(ctx, sources, filehash.Digest{1}, 1000, dst, nil)
		var kept *SourcesKeptError
		if !errors.As(err, &kept) || kept.Kept < 6 || len(kept.Sources) != 0 {
			t.Fatalf("round %d: %v %+v", round, err, kept)
		}
		if served.Load() != round+1 {
			t.Fatalf("round %d: %d searches", round, served.Load())
		}
		sources = kept.Sources
	}
}
