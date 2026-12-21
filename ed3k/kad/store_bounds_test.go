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
	if limit, used := n.records.hostLimit, n.records.usage[usageKey{poolSigned, groups(attacker).host}]; used > limit {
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

// Review K27: a host is held to a rate of records per kind.
func TestStoreRatePerHostAndKind(t *testing.T) {
	var r storeRate
	now := time.Now()
	ip := netip.MustParseAddr("8.8.8.8")
	for i := range storeRateBurst {
		if !r.allow(ip, wire.Kind_KEYWORD, now) {
			t.Fatal("refused within the burst", i)
		}
	}
	if r.allow(ip, wire.Kind_KEYWORD, now) {
		t.Fatal("burst exceeded")
	}
	if !r.allow(ip, wire.Kind_NOTE, now) || !r.allow(netip.MustParseAddr("8.8.8.9"), wire.Kind_KEYWORD, now) {
		t.Fatal("another kind or host refused")
	}
	if !r.allow(ip, wire.Kind_KEYWORD, now.Add(time.Second)) {
		t.Fatal("rate not refilled")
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
	if !n.records.identical(target, key, signed, true, now) {
		t.Fatal("identical copy via signer not recognised")
	}
	if n.records.identical(target, key, signed, false, now) {
		t.Fatal("a direct Store must credit its site")
	}
	other := &wire.Signed{Body: []byte{1, 2, 3}, Sigs: []*wire.Signature{{Alg: 1, Sig: []byte{5}}}}
	if n.records.identical(target, key, other, true, now) {
		t.Fatal("other signature taken as identical")
	}
}
