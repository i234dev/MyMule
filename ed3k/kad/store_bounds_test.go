package kad

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	wire "mymule/ed3k/proto"
)

// Review K23 (reviewer's proof, made a regression test): one host storing
// keyword records with expires = now + 1 s used to fill the quota ledger,
// after which every keyword store at the node was BUSY for 3.5 days. Its
// holds now count in its own store-wide share: it gets REJECTED, never
// BUSY, and an honest publisher still stores.
func TestLedgerFloodRefusesOnlyFlooder(t *testing.T) {
	n := NewNode(Config{Index: true, MaxRecords: 4096})
	now := time.Now().Truncate(time.Second)
	attacker := netip.MustParseAddr("8.1.1.1")
	results := map[wire.StoreResult]int{}
	for tg := 0; tg < 8; tg++ {
		target := recordTarget{KeywordTarget("word"+string(rune('a'+tg)), 0), wire.Kind_KEYWORD}
		for i := 0; i < 600; i++ {
			if i%100 == 0 {
				now = now.Add(2 * time.Second)
			}
			rec := keywordRecord(0, now.Add(time.Second))
			binary.BigEndian.PutUint32(rec.File.Root, uint32(tg*10000+i))
			pub := [32]byte{byte(i/300) + 1, byte(tg)}
			results[n.records.putSigned(target, pub, attacker, &wire.Signed{}, rec, 0, false, now)]++
		}
	}
	if results[wire.StoreResult_BUSY] != 0 || results[wire.StoreResult_REJECTED] == 0 {
		t.Fatalf("flooder results %v", results)
	}
	if limit, used := n.records.hostLimit, n.records.usage[usageKey{pool: poolSigned, prefix: groups(attacker).host}]; used > limit {
		t.Fatalf("flooder holds %d, share %d", used, limit)
	}
	honest := recordTarget{KeywordTarget("honest", 0), wire.Kind_KEYWORD}
	rec := keywordRecord(9, now.Add(7*24*time.Hour))
	if r := n.records.putSigned(honest, [32]byte{99}, netip.MustParseAddr("9.9.9.9"), &wire.Signed{}, rec, 0, false, now); r != wire.StoreResult_STORED {
		t.Fatalf("honest store after the flood: %v", r)
	}
	// The flooder's holds last half a lifetime from their store (§10.8),
	// then its share is free again.
	flood := recordTarget{KeywordTarget("worda", 0), wire.Kind_KEYWORD}
	again := keywordRecord(0, now.Add(3*24*time.Hour+time.Hour))
	binary.BigEndian.PutUint32(again.File.Root, 99999)
	if r := n.records.putSigned(flood, [32]byte{7}, attacker, &wire.Signed{}, again, 0, false, now.Add(3*24*time.Hour)); r != wire.StoreResult_REJECTED {
		t.Fatalf("flooder 3 days later: %v", r)
	}
	if r := n.records.putSigned(flood, [32]byte{7}, attacker, &wire.Signed{}, again, 0, false, now.Add(84*time.Hour+time.Minute)); r != wire.StoreResult_STORED {
		t.Fatalf("flooder after its holds lapsed: %v", r)
	}
}

// Review K24: one host, site and block each hold only a share of the store,
// over all targets and kinds, so a few sites can no longer fill it.
func TestStoreSharesPerHostSiteBlock(t *testing.T) {
	n := NewNode(Config{Index: true, MaxRecords: 1600})
	n.records.hostLimit, n.records.siteLimit, n.records.blockLimit = 1600/hostShare, 1600/siteShare, 1600/blockShare
	now := time.Now()
	next := 0
	put := func(ip string) wire.StoreResult {
		next++
		p := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{8, 8, 8, 8, 1, 1}}
		binary.BigEndian.PutUint32(p.Id, uint32(next))
		target := recordTarget{ID{byte(next), byte(next >> 8)}, wire.Kind_SOURCE}
		return n.records.putSource(target, p, "", netip.MustParseAddr(ip), now)
	}
	fill := func(ip string, want int) {
		t.Helper()
		stored := 0
		for range want + 10 {
			if put(ip) == wire.StoreResult_STORED {
				stored++
			}
		}
		if stored != want {
			t.Fatalf("%s stored %d, want %d", ip, stored, want)
		}
	}
	host, site, block := 1600/hostShare, 1600/siteShare, 1600/blockShare
	fill("8.1.1.1", host)            // the host share
	fill("8.1.1.2", host)            // same site, another host
	fill("8.1.1.3", site-2*host)     // the site share is reached
	fill("8.1.2.1", host)            // another site of the block
	fill("8.1.2.2", block-site-host) // the block share is reached
	fill("8.1.3.1", 0)               //
	fill("9.9.9.9", host)            // another block still stores
}

// Review K26: an eviction scan computes the zone of each family once, not
// once per target (a full sort of the table each).
func TestEvictScanComputesZoneOnce(t *testing.T) {
	n := NewNode(Config{Address4: netip.MustParseAddrPort("8.8.8.8:4662")})
	scans, tests := 0, 0
	n.records.far = func(now time.Time) func(ID) (ID, bool) {
		scans++
		far := n.farFunc(now)
		return func(target ID) (ID, bool) { tests++; return far(target) }
	}
	now := time.Now()
	for range 1000 {
		var tg ID
		rand.Read(tg[:])
		n.records.add(recordTarget{tg, wire.Kind_SOURCE}, recordKey{}, storedRecord{expires: now.Add(time.Hour)})
	}
	n.records.mu.Lock()
	n.records.evictFar(now)
	n.records.mu.Unlock()
	if scans != 1 || tests != 1000 {
		t.Fatalf("%d zone computations for %d targets", scans, tests)
	}
}

// Review K27: a host is held to a rate of records per kind. A host not seen
// before starts with a small burst, which grows to the full one while it is
// quiet (internal review 6, kad 3).
func TestStoreRatePerHostAndKind(t *testing.T) {
	var r storeRate
	now := time.Now()
	ip := netip.MustParseAddr("8.8.8.8")
	spend := func(at time.Time) (n int) {
		for r.allow(ip, wire.Kind_KEYWORD, at) {
			n++
		}
		return n
	}
	if n := spend(now); n != storeRateStart {
		t.Fatal("a new host's burst:", n)
	}
	if !r.allow(ip, wire.Kind_NOTE, now) || !r.allow(netip.MustParseAddr("8.8.4.4"), wire.Kind_KEYWORD, now) {
		t.Fatal("another kind or host refused")
	}
	if !r.allow(ip, wire.Kind_KEYWORD, now.Add(time.Second)) {
		t.Fatal("rate not refilled")
	}
	quiet := now.Add(time.Minute)
	if n := spend(quiet); n != storeRateBurst {
		t.Fatal("a quiet host's burst:", n)
	}
}

// Internal review 6, kad 3: the /64s of one /48 share their site's
// bucket, the /48s of one /32 their block's, so new addresses there gain
// nothing beyond them.
func TestStoreRatePerSiteAndBlock(t *testing.T) {
	var r storeRate
	now := time.Now()
	taken := 0
	for i := range 1000 {
		ip := netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, 0, 1, byte(i >> 8), byte(i), 15: 1})
		for r.allow(ip, wire.Kind_KEYWORD, now) {
			taken++
		}
	}
	if taken != siteRate*storeRateStart {
		t.Fatal("records taken from one site's /64s:", taken)
	}
	taken = 0
	for i := range 1000 {
		ip := netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb9, byte(i >> 8), byte(i), 15: 1})
		for r.allow(ip, wire.Kind_KEYWORD, now) {
			taken++
		}
	}
	if taken != blockRate*storeRateStart {
		t.Fatal("records taken from one block's /48s:", taken)
	}
}

// Internal review 6, kad 3: a full table never forgets a drained bucket,
// so its address does not come back with a full one; addresses without a
// bucket share one meanwhile.
func TestStoreRateKeepsDrainedBuckets(t *testing.T) {
	var r storeRate
	now := time.Now()
	drained := netip.MustParseAddr("8.8.8.8")
	for r.allow(drained, wire.Kind_KEYWORD, now) {
	}
	for i := range 2 * maxRateBuckets {
		ip := netip.AddrFrom4([4]byte{byte(10 + i>>16), byte(i >> 8), byte(i), 1})
		for r.allow(ip, wire.Kind_KEYWORD, now) {
		}
	}
	for level, size := range r.sizes {
		if size > maxRateBuckets {
			t.Fatal("level", level, "holds", size)
		}
	}
	later := now.Add(2 * time.Second) // within the 10 s a drained bucket takes to fill
	if n := func() (n int) {
		for r.allow(drained, wire.Kind_KEYWORD, later) {
			n++
		}
		return n
	}(); n > 2*storeRatePerSecond {
		t.Fatal("a drained host took", n)
	}
}

// Review K27: a Signed byte-identical to the one held is OLDER without a
// new verification (§11 Load), except for a direct Store meeting a record
// held via signer (§10.7).
func TestIdenticalRecordShortcut(t *testing.T) {
	n := NewNode(Config{Index: true})
	now := time.Now().Truncate(time.Second)
	target := recordTarget{KeywordTarget("example", 0), wire.Kind_KEYWORD}
	signed := &wire.Signed{Body: []byte{1, 2, 3}, Sigs: []*wire.Signature{{Alg: 1, Sig: []byte{4}}}}
	key := recordKey{pub: [32]byte{1}, root: [32]byte(keywordRecord(1, now).File.Root)}
	if r := n.records.putSigned(target, key.pub, netip.MustParseAddr("8.8.8.8"), signed, keywordRecord(1, now.Add(time.Hour)), 0, true, now); r != wire.StoreResult_STORED {
		t.Fatal(r)
	}
	if !n.records.identical(target, key, key.pub, signed, true, now) {
		t.Fatal("identical copy via signer not recognised")
	}
	if n.records.identical(target, key, key.pub, signed, false, now) {
		t.Fatal("a direct Store must credit its site")
	}
	other := &wire.Signed{Body: []byte{1, 2, 3}, Sigs: []*wire.Signature{{Alg: 1, Sig: []byte{5}}}}
	if n.records.identical(target, key, key.pub, other, true, now) {
		t.Fatal("other signature taken as identical")
	}
}
