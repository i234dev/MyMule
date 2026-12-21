package node

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/transfer"
)

func sharedFiles(t *testing.T, n *Node, count int, name func(int) string) []filehash.Digest {
	t.Helper()
	var roots []filehash.Digest
	for i := range count {
		content := fmt.Sprintf("content %d", i)
		file, err := transfer.IndexFile(bytes.NewReader([]byte(content)), int64(len(content)), name(i))
		if err != nil {
			t.Fatal(err)
		}
		n.Share(file)
		roots = append(roots, file.Root())
	}
	return roots
}

// staleJob runs one SOURCE job whose own Peer changes while its lookup
// runs (the address change is signalled as Connect does), with a batched
// target x stored 3 h ago with the old Peer. It returns the Peers the
// batch carried.
func staleJob(t *testing.T, running bool) (p *kadPublisher, primary, x *sourceTarget, old, moved *wire.Peer, batchPeers []*wire.Peer) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	n, _ := testNode(t, false)
	roots := sharedFiles(t, n, 2, func(i int) string { return fmt.Sprintf("s%d", i) })
	now := time.Now()
	p = newKadPublisher(n, roots, nil, now)
	old = n.sourcePeer()
	fam := p.families[0]
	primary, x = fam.targets[0], fam.targets[1]
	// Adjacent IDs: x lies inside the radius of any closest set.
	primary.id, x.id = kad.ID{0x55}, kad.ID{0x55, 15: 1}
	primary.due = now
	x.stored, x.due, x.peer = now.Add(-3*time.Hour), now.Add(time.Hour), old
	if running {
		p.restore.change(now)
		p.restore.start()
	}
	var once sync.Once
	var mu sync.Mutex
	var members []kad.Contact
	for range 8 {
		c, _ := fakeKadNode(t, &wire.Hello{Caps: 1, Nat: 1}, false, func(r *wire.KadRequest) (proto.Message, error) {
			if r.Want != 0 {
				once.Do(func() {
					if !n.observed.DeclareOpen(netip.MustParseAddrPort("10.9.8.7:4662"), true) {
						t.Error("declare")
					}
					p.ownPeer(n.sourcePeer(), time.Now())
				})
			} else {
				mu.Lock()
				batchPeers = append(batchPeers, r.GetStore().GetSource())
				mu.Unlock()
			}
			return &wire.KadAnswer{Responsible: true}, nil
		})
		members = append(members, c)
	}
	fam.seeds = members
	p.mu.Lock()
	primary.busy = true
	fam.jobs++
	fam.regions[primary.id[0]]++
	p.jobs.Add(1)
	p.mu.Unlock()
	p.sourceJob(ctx, fam, primary)
	moved = n.sourcePeer()
	if !peerChanged(old, moved) {
		t.Fatal("declared endpoint did not change the own Peer")
	}
	return p, primary, x, old, moved, batchPeers
}

// Review router 2, §10.4 Own address changed: an address change while a
// job's lookup runs is not lost. The batch carries the Peer read as it goes
// out; the primary target, stored by the lookup with the old Peer, starts
// the next re-store, in which it is flagged, not left with the old Peer
// for 4 h.
func TestSourcePeerChangedDuringLookup(t *testing.T) {
	p, primary, x, old, moved, batchPeers := staleJob(t, false)
	if len(batchPeers) == 0 {
		t.Fatal("no batch sent")
	}
	for _, peer := range batchPeers {
		if !proto.Equal(peer, moved) {
			t.Fatalf("batch carried %v, want the new Peer %v", peer, moved)
		}
	}
	if !proto.Equal(x.peer, moved) || time.Since(x.stored) > time.Minute || x.restore {
		t.Fatalf("x: peer %v stored %v ago restore %v", x.peer, time.Since(x.stored), x.restore)
	}
	if !proto.Equal(primary.peer, old) {
		t.Fatalf("primary stored with %v, want the old Peer", primary.peer)
	}
	if !p.restore.ready(time.Now()) {
		t.Fatal("no re-store pending after a store with a Peer no longer current")
	}
	// The re-store flags the primary target only: x is out with the new
	// Peer already.
	if !peerChanged(primary.peer, moved) || peerChanged(x.peer, moved) {
		t.Fatal("peer generations")
	}
}

// The same with a re-store running: the primary target goes out again at
// once with it.
func TestSourcePeerChangedDuringRestore(t *testing.T) {
	_, primary, x, _, moved, _ := staleJob(t, true)
	if !primary.restore || primary.due.After(time.Now()) {
		t.Fatalf("primary stored with an old Peer during a re-store: restore %v due in %v", primary.restore, time.Until(primary.due))
	}
	if !proto.Equal(x.peer, moved) || x.restore {
		t.Fatal("x not stored with the new Peer", x.peer, moved, x.restore, time.Since(x.stored))
	}
}

// Review router 1: a signal whose Peer equals the last one starts no
// re-store, and a re-store finding every record out with the current Peer
// is none: no target out of turn, the wait does not grow.
func TestRestoreOnlyOnRealChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	routers := kadNetwork(t, ctx, 2)
	n, _ := leafNode(t, ctx, Config{}, routers)
	roots := sharedFiles(t, n, 2, func(i int) string { return fmt.Sprintf("r%d", i) })
	now := time.Now()
	p := newKadPublisher(n, roots, nil, now)
	p.families[1].targets = nil
	current := n.sourcePeer()
	for _, target := range p.families[0].targets {
		target.stored, target.due, target.peer = now.Add(-time.Minute), now.Add(sourceRenew), current
	}
	for range 10 {
		p.ownPeer(n.sourcePeer(), time.Now())
	}
	if p.restore.pending || p.restore.running {
		t.Fatal("signals without a Peer change started a re-store")
	}
	// A signal that is a change by its own judge (the Peer came back
	// before the re-store) re-stores nothing.
	p.peer = &wire.Peer{}
	p.ownPeer(n.sourcePeer(), time.Now())
	if !p.restore.pending {
		t.Fatal("a real change did not start a re-store")
	}
	p.dispatch(ctx, time.Now())
	p.jobs.Wait()
	for _, target := range p.families[0].targets {
		if target.restore || !target.due.Equal(now.Add(sourceRenew)) {
			t.Fatalf("target with the current Peer out of turn: due in %v", time.Until(target.due))
		}
	}
	if p.restore.pending || p.restore.running || !p.restore.next.IsZero() || p.restore.wait != restoreMin {
		t.Fatalf("empty re-store counted: %+v", p.restore)
	}
}

// §10.4 Own address changed lists what changes the own Peer: a relay list
// keeping one of its relays is no change, one whose every relay is gone
// is, and so is a relay where there was none.
func TestPeerChanged(t *testing.T) {
	ep := func(s string) []byte { return endpoint.Append(nil, netip.MustParseAddrPort(s)) }
	relay := func(id byte, s string) []byte { return append(bytes.Repeat([]byte{id}, 16), ep(s)...) }
	base := &wire.Peer{Ep4: ep("1.2.3.4:5"), Relays4: append(relay(1, "8.8.8.8:1"), relay(2, "9.9.9.9:2")...)}
	for _, test := range []struct {
		name    string
		peer    *wire.Peer
		changed bool
	}{
		{"same", proto.Clone(base).(*wire.Peer), false},
		{"relays reordered", &wire.Peer{Ep4: base.Ep4, Relays4: append(relay(2, "9.9.9.9:2"), relay(1, "8.8.8.8:1")...)}, false},
		{"one relay replaced", &wire.Peer{Ep4: base.Ep4, Relays4: append(relay(2, "9.9.9.9:2"), relay(3, "7.7.7.7:3")...)}, false},
		{"one relay lost", &wire.Peer{Ep4: base.Ep4, Relays4: relay(1, "8.8.8.8:1")}, false},
		{"every relay gone", &wire.Peer{Ep4: base.Ep4, Relays4: relay(3, "7.7.7.7:3")}, true},
		{"no relay left", &wire.Peer{Ep4: base.Ep4}, true},
		{"endpoint moved", &wire.Peer{Ep4: ep("1.2.3.4:6"), Relays4: base.Relays4}, true},
		{"family gained", &wire.Peer{Ep4: base.Ep4, Ep6: ep("[2001:db8::1]:5"), Relays4: base.Relays4}, true},
		{"relays where there were none", &wire.Peer{Ep4: base.Ep4, Relays4: base.Relays4, Relays6: append(bytes.Repeat([]byte{4}, 16), ep("[2001:db8::2]:7")...)}, true},
	} {
		if got := peerChanged(base, test.peer); got != test.changed {
			t.Errorf("%s: changed %v", test.name, got)
		}
	}
	if !peerChanged(nil, base) {
		t.Error("a Peer not known is no change")
	}
}

// The Peer of each target's last store survives a restart, so that a node
// whose address did not change re-stores nothing after it.
func TestPublishStatePeers(t *testing.T) {
	n, _ := testNode(t, false)
	n.config.PublishPath = t.TempDir() + "/publish"
	roots := sharedFiles(t, n, 3, func(i int) string { return fmt.Sprintf("p%d", i) })
	now := time.Now()
	p := newKadPublisher(n, roots, nil, now)
	current := n.sourcePeer()
	other := &wire.Peer{Ep4: endpoint.Append(nil, netip.MustParseAddrPort("10.1.1.1:1"))}
	fam := p.families[0]
	fam.targets[0].stored, fam.targets[0].peer = now, current
	fam.targets[1].stored, fam.targets[1].peer = now, other
	p.dirty = true
	p.save()
	p = newKadPublisher(n, roots, nil, now)
	fam = p.families[0]
	if !proto.Equal(fam.targets[0].peer, current) || !proto.Equal(fam.targets[1].peer, other) || fam.targets[2].peer != nil || p.families[1].targets[0].peer != nil {
		t.Fatal("Peers not read back", fam.targets[0].peer, fam.targets[1].peer, fam.targets[2].peer)
	}
}

// Review router low: a keyword over 255 B keeps its time over a restart
// and is not stored again at once.
func TestPublishStateLongKeyword(t *testing.T) {
	n, _ := testNode(t, false)
	n.config.PublishNames = true
	root := filehash.Digest{1}
	long := strings.Repeat("ß", 200) // 400 B
	now := time.Unix(1_800_000_000, 0)
	p := &kadPublisher{n: n, names: newNameSet()}
	for f := range p.families {
		p.families[f] = &sourceFamily{ipv6: f == 1, regions: map[byte]int{}, targets: []*sourceTarget{{root: root, id: kad.ID(root[:16])}}}
	}
	p.names.set(nameKey{root, long}, nameRecord{at: now.Add(time.Hour), renew: true})
	p.names.set(nameKey{root, "short"}, nameRecord{at: now.Add(2 * time.Hour), renew: true})
	saved, ok := decodePublishState(p.encode())
	if !ok {
		t.Fatal("state does not read back")
	}
	if at, ok := saved[root].name(long); !ok || !at.Equal(now.Add(time.Hour)) {
		t.Fatal("long keyword read back", at, ok)
	}
	if at, ok := saved[root].name("short"); !ok || !at.Equal(now.Add(2*time.Hour)) {
		t.Fatal("short keyword read back", at, ok)
	}
}

// Review router low: renewals come before a backlog of new records, the
// most urgent first, and a renewal waiting calls in more keyword Stores.
func TestKeywordRenewalsFirst(t *testing.T) {
	now := time.Now()
	p := &kadPublisher{names: newNameSet(), words: map[string]bool{}}
	for i := range 1000 {
		p.names.set(nameKey{filehash.Digest{byte(i), byte(i >> 8)}, fmt.Sprintf("new%04d", i)}, nameRecord{at: now.Add(-time.Hour)})
	}
	p.names.set(nameKey{filehash.Digest{1}, "late"}, nameRecord{at: now.Add(-10 * time.Minute), renew: true})
	p.names.set(nameKey{filehash.Digest{2}, "later"}, nameRecord{at: now.Add(-5 * time.Minute), renew: true})
	p.names.set(nameKey{filehash.Digest{3}, "notyet"}, nameRecord{at: now.Add(time.Hour), renew: true})
	p.names.flush()
	if w, keys := p.nextWord(now); w != "late" || len(keys) != 1 {
		t.Fatal("first", w, len(keys))
	}
	p.words["late"] = true
	if w, _ := p.nextWord(now); w != "later" {
		t.Fatal("second", w)
	}
	p.words["later"] = true
	if w, _ := p.nextWord(now); w != "new0000" {
		t.Fatal("third", w)
	}
	// A new record due 2 h before a renewal goes first: it waited as long.
	p.names.set(nameKey{filehash.Digest{4}, "old"}, nameRecord{at: now.Add(-3 * time.Hour)})
	p.names.flush()
	delete(p.words, "late")
	if w, _ := p.nextWord(now); w != "old" {
		t.Fatal("fourth", w)
	}
	if got := p.nameWorkers(now); got != nameWorkers {
		t.Fatal("workers", got)
	}
	p.names.set(nameKey{filehash.Digest{1}, "late"}, nameRecord{at: now.Add(-nameBacklog), renew: true})
	p.names.flush()
	if got := p.nameWorkers(now); got != nameWorkersMore {
		t.Fatal("workers with a renewal waiting", got)
	}
	// Removal leaves the heaps consistent.
	for k := range p.names.all {
		p.names.del(k)
	}
	p.names.flush()
	if w, _ := p.nextWord(now.Add(time.Hour)); w != "" || p.names.len() != 0 || len(p.names.renew.items) != 0 || len(p.names.fresh.items) != 0 {
		t.Fatal("not empty", w)
	}
}
