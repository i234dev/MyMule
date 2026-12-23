package kad

import (
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	wire "mymule/ed3k/proto"
)

// docs/store-eviction.md §9: a full node drops records far outside its
// zone to take a Store, instead of answering BUSY; an index node never. Not
// while it is still responsible for the target, fewer than K contacts being
// closer to it (§10.8), and never the kinds not simply stored again.
func TestEvictFarWhenFull(t *testing.T) {
	for _, index := range []bool{false, true} {
		var id ID
		rand.Read(id[:])
		n := NewNode(Config{ID: id, Named: true, Index: index, Address4: netip.MustParseAddrPort("127.0.0.1:9")})
		own, _ := n.v4.Own()
		for i := 0; len(n.v4.entries) < zoneContactCount && i < 1<<20; i++ {
			var c ID
			rand.Read(c[:])
			ep := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 1, byte(i >> 8), byte(i)}), 4662)
			if bucketIndex(own, RoutingID(c, ep.Addr(), true)) >= 8 {
				n.v4.insert(tableEntry{contact: Contact{c, ep}})
			}
		}
		far := own
		far[0] ^= 0x80
		now := time.Now()
		source := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{127, 0, 0, 1, 0, 9}}
		ip := netip.MustParseAddr("127.0.0.1")
		if r := n.records.putSource(recordTarget{far, wire.Kind_SOURCE}, source, "", ip, now); r != wire.StoreResult_STORED {
			t.Fatal(r)
		}
		head := recordTarget{far, wire.Kind_HEAD}
		n.records.add(head, recordKey{}, storedRecord{expires: now.Add(time.Hour), signed: &wire.Signed{}})
		n.records.count = n.records.capacity
		other := &wire.Peer{Id: append(make([]byte, 15), 1), Ep4: source.Ep4}
		if r := n.records.putSource(recordTarget{own, wire.Kind_SOURCE}, other, "", ip, now); r != wire.StoreResult_BUSY {
			t.Fatal("evicted while responsible for the far target:", r)
		}
		for i := 0; n.v4.closerCount(far, own, bucketSize) < bucketSize && i < 1<<20; i++ {
			var c ID
			rand.Read(c[:])
			ep := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 2, byte(i >> 8), byte(i)}), 4662)
			if bucketIndex(own, RoutingID(c, ep.Addr(), true)) == 0 {
				n.v4.insert(tableEntry{contact: Contact{c, ep}})
			}
		}
		n.records.evictPause = time.Time{}
		r := n.records.putSource(recordTarget{own, wire.Kind_SOURCE}, other, "", ip, now)
		if len(n.records.sets[head]) != 1 {
			t.Fatal("a HEAD record was evicted")
		}
		_, kept := n.records.sets[recordTarget{far, wire.Kind_SOURCE}]
		if index && (r != wire.StoreResult_BUSY || !kept) || !index && (r != wire.StoreResult_STORED || kept) {
			t.Fatalf("index %v: %v, far record kept %v", index, r, kept)
		}
	}
}
