package kad

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"mymule/ed3k/identity"
	wire "mymule/ed3k/proto"
)

// Review K49, §7.1: a file of size 0 has the root BLAKE3(""); a keyword
// record saying otherwise is refused when stored and dropped when found.
func TestEmptyFileNeedsEmptyRoot(t *testing.T) {
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	target := KeywordTarget("example", 0)
	other := bytes.Repeat([]byte{7}, 32)
	for _, c := range []struct {
		root  []byte
		size  uint64
		valid bool
	}{
		{emptyRoot[:], 0, true},
		{other, 0, false},
		{make([]byte, 32), 0, false},
		{other, 1, true},
	} {
		record := &wire.Record{Expires: in(now, day), File: &wire.FileInfo{Name: "example.txt", Root: c.root, Size: c.size}}
		// Signed as a faulty publisher would, past SignRecord's own check.
		signed := signAs(t, key, wire.Kind_KEYWORD, target, record)
		for _, storing := range []bool{true, false} {
			if _, _, err := VerifyRecord(key.Public(), wire.Kind_KEYWORD, target, 0, signed, now, storing); (err == nil) != c.valid {
				t.Errorf("size %d, root %x, storing %v: %v", c.size, c.root[:4], storing, err)
			}
		}
	}
}

// Review K50: at a full CLAIM target a record over its sender's share of the
// memory is DECLINED and the weakest zone stays, with its site.
func TestDeclinedClaimKeepsWeakestZone(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	n := NewNode(Config{MaxRecords: 1600})
	s := &n.records
	target := recordTarget{ID{1}, wire.Kind_CLAIM}
	id := func(i int) (b [32]byte) {
		binary.BigEndian.PutUint32(b[:], uint32(i+1))
		return b
	}
	claim := func(z int, ip netip.Addr) wire.StoreResult {
		root := id(z)
		r := &wire.Record{Expires: in(now, 5*day), Claim: &wire.Claim{Zone: root[:]}}
		return s.putSigned(target, id(z), ip, &wire.Signed{}, r, 0, false, now)
	}
	keyword := func(i int, ip netip.Addr) wire.StoreResult {
		root := id(i)
		r := &wire.Record{Expires: in(now, 5*day), File: &wire.FileInfo{Name: "x", Root: root[:], Size: 1}}
		return s.putSigned(recordTarget{ID{2}, wire.Kind_KEYWORD}, id(i), ip, &wire.Signed{Body: make([]byte, 900)}, r, 0, false, now)
	}
	for z := range 64 {
		if r := claim(z, netip.AddrFrom4([4]byte{byte(20 + z), 1, 1, 1})); r != stored {
			t.Fatal(z, r)
		}
	}
	// The sender holds fewer records than its share, but more memory than
	// it once others have filled the store by half.
	sender := netip.MustParseAddr("8.1.1.1")
	for i := range s.hostLimit - 10 {
		if r := keyword(i, sender); r != stored {
			t.Fatal(i, r)
		}
	}
	for i := 0; 2*s.units < s.maxUnits()+100; i++ { // still half full without a zone
		if r := keyword(1000+i, netip.AddrFrom4([4]byte{byte(100 + i%100), 1, 1, 1})); r != stored {
			t.Fatal(i, r)
		}
	}
	units, sites := s.units, s.siteCount
	if r := claim(100, sender); r != wire.StoreResult_DECLINED {
		t.Fatal("over its share of the memory:", r)
	}
	if len(s.roots[target]) != 64 || s.roots[target][id(100)] != nil || len(s.refused[target]) != 0 ||
		s.units != units || s.siteCount != sites {
		t.Fatal("a refused record changed the target: zones", len(s.roots[target]), "refused", len(s.refused[target]))
	}
	for z := range 64 {
		if s.roots[target][id(z)] == nil || len(s.sites[target][id(z)]) != 1 {
			t.Fatal("zone lost:", z)
		}
	}
	recount(t, s)
	// One within its share still takes the place.
	if r := claim(101, netip.MustParseAddr("9.1.1.1")); r != stored || s.roots[target][id(101)] == nil || len(s.roots[target]) != 64 {
		t.Fatal("within its share:", r)
	}
	recount(t, s)
}

// As K50, for the record that gives way at a full PROXY target when the
// store has no room for the new one.
func TestBusyAdKeepsDisplaced(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s := &NewNode(Config{MaxRecords: 1600}).records
	target := recordTarget{ID{1}, wire.Kind_PROXY}
	put := func(i int, ip netip.Addr) wire.StoreResult {
		return s.putPeer(target, peerStore{id: [32]byte{byte(i), 1}, source: &wire.Peer{}, ad: &wire.Signed{}, until: now.Add(time.Hour)}, ip, now)
	}
	for i := range 64 {
		if r := put(i, siteAddr(i/2)); r != stored {
			t.Fatal(i, r)
		}
	}
	capacity := s.capacity
	s.capacity = 32
	if r := put(100, siteAddr(100)); r != wire.StoreResult_BUSY || len(s.sets[target]) != 64 {
		t.Fatal(r, len(s.sets[target]))
	}
	recount(t, s)
	s.capacity = capacity
	if r := put(100, siteAddr(100)); r != stored || len(s.sets[target]) != 64 {
		t.Fatal(r, len(s.sets[target]))
	}
	recount(t, s)
}
