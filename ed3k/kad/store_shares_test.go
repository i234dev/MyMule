package kad

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/identity"
	wire "mymule/ed3k/proto"
)

// signedStore sends one KEYWORD record through the Store path of a node, as
// storeRecords does for a record of Store.files.
func signedStore(t *testing.T, n *Node, key *identity.NodeKey, target ID, ip netip.Addr, body *wire.Record, now time.Time) wire.StoreResult {
	t.Helper()
	signed, err := SignRecord(key, wire.Kind_KEYWORD, target, 0, body)
	if err != nil {
		t.Fatal(err)
	}
	original, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	r := &wire.KadRequest{Target: target[:], Kind: wire.Kind_KEYWORD}
	return n.storeSigned(r, storeSender{pub: key.Public(), forwarded: false, ip: ip, acceptable: true}, signed, original, now)
}

func fileRecord(root uint32, expires time.Time) *wire.Record {
	rec := keywordRecord(0, expires)
	binary.BigEndian.PutUint32(rec.File.Root, root)
	return rec
}

// Review K40: a host at its store-wide share used to get REJECTED for an
// identical copy, an older copy and a renewal of a record it holds, while
// the same renewal straight into putSigned was STORED. OLDER comes before
// the address limits, and a renewal from the host holding the record adds
// nothing to its share (ip-diversity.md §2.4, §10.8).
func TestHeldRecordBeforeStoreShare(t *testing.T) {
	n := NewNode(Config{Index: true, MaxRecords: 4096})
	n.records.hostLimit = 4
	now := time.Now().Truncate(time.Second)
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	target := KeywordTarget("example", 0)
	host := netip.MustParseAddr("8.1.1.1")
	held := fileRecord(1, now.Add(48*time.Hour))
	if r := signedStore(t, n, key, target, host, held, now); r != wire.StoreResult_STORED {
		t.Fatal("first store:", r)
	}
	tg := recordTarget{target, wire.Kind_KEYWORD}
	for i := range 3 {
		if r := n.records.putSigned(tg, [32]byte{byte(i + 1)}, host, &wire.Signed{}, fileRecord(uint32(10+i), now.Add(48*time.Hour)), 0, false, now); r != wire.StoreResult_STORED {
			t.Fatal("filling the share:", r)
		}
	}
	if r := signedStore(t, n, key, target, host, fileRecord(2, now.Add(48*time.Hour)), now); r != wire.StoreResult_REJECTED {
		t.Fatal("a new file of a host at its share:", r)
	}
	if r := signedStore(t, n, key, target, host, held, now); r != wire.StoreResult_OLDER {
		t.Fatal("identical copy:", r)
	}
	if r := signedStore(t, n, key, target, host, fileRecord(1, now.Add(30*time.Hour)), now); r != wire.StoreResult_OLDER {
		t.Fatal("older copy:", r)
	}
	// An older copy sent from another host at its share is OLDER too.
	other := netip.MustParseAddr("9.1.1.1")
	for i := range 4 {
		n.records.putSigned(tg, [32]byte{byte(i + 20)}, other, &wire.Signed{}, fileRecord(uint32(20+i), now.Add(48*time.Hour)), 0, false, now)
	}
	if r := signedStore(t, n, key, target, other, fileRecord(1, now.Add(30*time.Hour)), now); r != wire.StoreResult_OLDER {
		t.Fatal("older copy from another host at its share:", r)
	}
	if r := signedStore(t, n, key, target, host, fileRecord(1, now.Add(72*time.Hour)), now); r != wire.StoreResult_STORED {
		t.Fatal("renewal:", r)
	}
	// A renewal from a host holding no record of that publisher counts as
	// new there: REJECTED at its share, the held record stays.
	if r := signedStore(t, n, key, target, other, fileRecord(1, now.Add(96*time.Hour)), now); r != wire.StoreResult_REJECTED {
		t.Fatal("renewal from a host at its share holding none:", r)
	}
}

// Review K41: a keyword record costs one unit of its host's share, not two,
// SOURCE records are counted apart from signed ones, and an index node lets
// a host hold far more than 1/16 of its store.
func TestSourceSharesApartFromKeywords(t *testing.T) {
	n := NewNode(Config{Index: true, MaxRecords: 65536})
	if n.records.hostLimit != 65536/4 {
		t.Fatalf("index host share %d", n.records.hostLimit)
	}
	now := time.Now()
	host := netip.MustParseAddr("8.1.1.1")
	stored := 0
	for i := range 5000 {
		tg := recordTarget{KeywordTarget("word"+string(rune('a'+i%20)), 0), wire.Kind_KEYWORD}
		if n.records.putSigned(tg, [32]byte{1}, host, &wire.Signed{}, fileRecord(uint32(i), now.Add(48*time.Hour)), 0, false, now) == wire.StoreResult_STORED {
			stored++
		}
	}
	if stored != 5000 || n.records.usage[usageKey{pool: poolSigned, prefix: groups(host).host}] != 5000 {
		t.Fatalf("stored %d keyword records, %d units", stored, n.records.usage[usageKey{pool: poolSigned, prefix: groups(host).host}])
	}
	n.records.hostLimit = 5000 // the signed pool is now at its share
	if r := n.records.putSigned(recordTarget{KeywordTarget("more", 0), wire.Kind_KEYWORD}, [32]byte{1}, host, &wire.Signed{}, fileRecord(99999, now.Add(48*time.Hour)), 0, false, now); r != wire.StoreResult_REJECTED {
		t.Fatal("keyword beyond the share:", r)
	}
	p := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{8, 1, 1, 1, 1, 1}}
	if r := n.records.putSource(recordTarget{ID{1}, wire.Kind_SOURCE}, p, "", host, now); r != wire.StoreResult_STORED {
		t.Fatal("SOURCE refused for keyword volume:", r)
	}
}

// docs/store-eviction.md §5, §10.8; review K46: a Kad router enforces the
// shares of 1/16, 1/8 and 1/4 once its store is half full. Below that a
// large honest publisher is not refused while the node has room, up to that
// half. Over a share is own policy at a router: DECLINED, not REJECTED.
func TestRouterSharesAboveHalfFull(t *testing.T) {
	n := NewNode(Config{MaxRecords: 1600})
	now := time.Now()
	next := 0
	put := func(ip netip.Addr) wire.StoreResult {
		i := next
		next++
		p := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{8, 8, 8, 8, 1, 1}}
		binary.BigEndian.PutUint32(p.Id, uint32(i))
		return n.records.putSource(recordTarget{ID{byte(i), byte(i >> 8)}, wire.Kind_SOURCE}, p, "", ip, now)
	}
	a, b, c := netip.MustParseAddr("8.1.1.1"), netip.MustParseAddr("9.1.1.1"), netip.MustParseAddr("12.1.1.1")
	for i := range 800 {
		if r := put(a); r != wire.StoreResult_STORED {
			t.Fatal(i, r)
		}
	}
	if r := put(a); r != wire.StoreResult_DECLINED || n.records.count != 800 {
		t.Fatal("over its share once half full:", r, n.records.count)
	}
	for i := range 100 {
		if r := put(b); r != wire.StoreResult_STORED {
			t.Fatal("another host within 1/16:", i, r)
		}
	}
	// Half full: a host holds at most 1/16.
	for i := range 100 {
		if r := put(c); r != wire.StoreResult_STORED {
			t.Fatal("third host within 1/16:", i, r)
		}
	}
	if r := put(c); r != wire.StoreResult_DECLINED {
		t.Fatal("over its share in a half-full store:", r)
	}
	if r := put(netip.MustParseAddr("11.1.1.1")); r != wire.StoreResult_STORED {
		t.Fatal("a fourth host:", r)
	}
}

// Review K42: in a named network private addresses are exempt from every
// address limit (ip-diversity.md §1), as from the routing table's.
func TestPrivateHostsExemptInNamedNetwork(t *testing.T) {
	now := time.Now()
	private := netip.MustParseAddr("10.0.0.1")
	for _, named := range []bool{true, false} {
		n := NewNode(Config{Index: true, Named: named, MaxRecords: 4096})
		n.records.hostLimit = 4
		source := recordTarget{ID{1}, wire.Kind_SOURCE}
		stored := 0
		for i := range 20 {
			p := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{10, 0, 0, 1, 1, 1}}
			binary.BigEndian.PutUint32(p.Id, uint32(i+1))
			if n.records.putSource(source, p, "", private, now) == wire.StoreResult_STORED {
				stored++
			}
		}
		notes := 0
		for i := range 6 {
			note := &wire.Record{Expires: uint64(now.Add(48 * time.Hour).Unix()), Note: &wire.Note{}}
			if n.records.putSigned(recordTarget{ID{2}, wire.Kind_NOTE}, [32]byte{byte(i + 1)}, private, &wire.Signed{}, note, 0, false, now) == wire.StoreResult_STORED {
				notes++
			}
		}
		if named && (stored != 20 || notes != 6) || !named && (stored != 4 || notes != 4) {
			t.Fatalf("named %v: %d of 20 sources, %d of 6 notes stored", named, stored, notes)
		}
		// Still told apart by site, each private address as its own.
		if site := n.records.sets[source][recordKey{pub: [32]byte{0, 0, 0, 1}}].site; named && site.Bits() != 32 || !named && site.Bits() != 24 {
			t.Fatalf("named %v: private source counted in site %v", named, site)
		}
		if admits := n.records.admits(recordTarget{ID{3}, wire.Kind_NOTE}, recordKey{}, private, now); admits != named {
			t.Fatalf("named %v: host at its share admitted %v", named, admits)
		}
	}
}

// Review K43: the level size is per role: the spec's 100,000 at a Kad
// router, the operator's choice at an index node.
func TestLevelSizePerRole(t *testing.T) {
	if n := NewNode(Config{MaxRecords: 1024}); n.records.levelSize != 100000 {
		t.Fatal("router level size", n.records.levelSize)
	}
	if n := NewNode(Config{Index: true, MaxRecords: 1024}); n.records.levelSize != 1024 {
		t.Fatal("index level size", n.records.levelSize)
	}
	n := NewNode(Config{Index: true, MaxRecords: 1024, LevelSize: 2})
	now := time.Now()
	tg := recordTarget{KeywordTarget("example", 0), wire.Kind_KEYWORD}
	for i, want := range []wire.StoreResult{wire.StoreResult_STORED, wire.StoreResult_STORED, wire.StoreResult_FULL} {
		if r := n.records.putSigned(tg, [32]byte{1}, siteAddr(i+1), &wire.Signed{}, fileRecord(uint32(i), now.Add(48*time.Hour)), 0, false, now); r != want {
			t.Fatalf("file %d: %v, want %v", i, r, want)
		}
	}
}

// Review K44: an index node takes a client's records at a wider rate: a
// client's 50,000 records within some 25 s, where a router takes minutes.
// A new host starts with a smaller burst (internal review 6, kad 3).
func TestIndexStoreRateWider(t *testing.T) {
	now := time.Now()
	ip := netip.MustParseAddr("8.8.8.8")
	within := func(r *storeRate, records int, span time.Duration) bool {
		taken := 0
		for at := now; !at.After(now.Add(span)) && taken < records; at = at.Add(100 * time.Millisecond) {
			for taken < records && r.allow(ip, wire.Kind_KEYWORD, at) {
				taken++
			}
		}
		return taken == records
	}
	if !within(&storeRate{index: true}, 50000, 30*time.Second) {
		t.Fatal("index took fewer than 50,000 records in 30 s")
	}
	if within(&storeRate{}, 50000, 30*time.Second) {
		t.Fatal("router took an index node's rate")
	}
	if n := NewNode(Config{Index: true}); !n.rate.index || !n.searches.index || !n.searches.search {
		t.Fatal("index node without the index rate")
	}
}
