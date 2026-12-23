package kad

import (
	"bytes"
	"maps"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/internal/checkpoint"
	wire "mymule/ed3k/proto"
)

// recount checks every counter of the store against the records and holds.
func recount(t *testing.T, s *recordStore) {
	t.Helper()
	usage, held := map[usageKey]int{}, map[heldKey]int{}
	count, units := 0, 0
	for target, set := range s.sets {
		crowd := map[netip.Prefix]int{}
		for key, r := range set {
			count++
			units += r.units(target.kind)
			for i, p := range []netip.Prefix{r.host, r.site, r.block} {
				usage[usageKey{poolOf(target.kind), p, true}] += r.units(target.kind)
				if !placed(target.kind) {
					usage[usageKey{pool: poolOf(target.kind), prefix: p}]++
				}
				if class := ruleOf(target.kind).held; class != heldNone && i < 2 {
					held[heldKey{class, p}]++
				}
				if i < 2 {
					crowd[p]++
				}
			}
			if placed(target.kind) != s.roots[target][key.root][key.pub] {
				t.Fatal("roots of", target.kind)
			}
		}
		if c := s.crowds[target]; c != nil && !maps.Equal(c, crowd) {
			t.Fatal("crowd of", target.kind)
		}
		if target.kind == wire.Kind_MAIL && s.boxes[target] == 0 {
			t.Fatal("mail without an epoch")
		}
	}
	holds, sites := 0, 0
	for target, ledger := range s.ledgers {
		files := map[quotaKey]int{}
		for k, h := range ledger {
			holds++
			files[k.who()]++
			if k.charged() {
				for _, p := range []netip.Prefix{h.g.host, h.g.site, h.g.block} {
					usage[usageKey{pool: poolSigned, prefix: p}]++
				}
			}
		}
		if !maps.Equal(files, s.files[target]) {
			t.Fatal("files of", target.kind)
		}
	}
	for _, entries := range s.sites {
		for _, set := range entries {
			sites += len(set)
		}
	}
	for target, zones := range s.refused {
		for zone, z := range zones {
			sites += len(z.sites)
			if s.roots[target][zone] != nil {
				t.Fatal("a zone held and refused at once")
			}
		}
	}
	if count != s.count || units != s.units || holds != s.ledgerCount || sites != s.siteCount {
		t.Fatalf("records %d/%d, units %d/%d, holds %d/%d, sites %d/%d", s.count, count, s.units, units, s.ledgerCount, holds, s.siteCount, sites)
	}
	if !maps.Equal(usage, s.usage) || !maps.Equal(held, s.held) {
		t.Fatal("usage or held counts drifted")
	}
}

// Internal review 7: random stores of every shape, expiries and eviction
// keep each counter equal to a recount.
func TestStoreCountersNeverDrift(t *testing.T) {
	for seed := range uint64(6) {
		rng := rand.New(rand.NewPCG(seed, 7))
		n := NewNode(Config{MaxRecords: 300 + 700*int(seed%2)})
		s := &n.records
		now := time.Now().Truncate(time.Second)
		kinds := []wire.Kind{wire.Kind_SOURCE, wire.Kind_KEYWORD, wire.Kind_NOTE, wire.Kind_MEMBER, wire.Kind_LIVE, wire.Kind_FRIEND,
			wire.Kind_CLAIM, wire.Kind_CLAIM, wire.Kind_CLAIM, wire.Kind_MAIL, wire.Kind_PROXY, wire.Kind_ANON}
		s.far = func(time.Time) func(ID) (ID, bool) {
			return func(target ID) (ID, bool) { return target, target[0]%5 == 0 }
		}
		for step := range 6000 {
			now = now.Add(time.Duration(rng.IntN(200)) * time.Second)
			kind := kinds[rng.IntN(len(kinds))]
			target := recordTarget{ID{byte(rng.IntN(3))}, kind}
			ip := netip.AddrFrom4([4]byte{byte(20 + rng.IntN(12)), byte(rng.IntN(12)), 1, byte(rng.IntN(3))})
			pub := [32]byte{byte(rng.IntN(200)), 1}
			entry := bytes.Repeat([]byte{byte(rng.IntN(150))}, 32)
			end := now.Add(time.Duration(1+rng.IntN(6*86400)) * time.Second)
			switch ruleOf(kind).shape {
			case shapeMail:
				s.putMail(target, append(make([]byte, 1023), byte(rng.IntN(256))), ip, now)
			case shapePeer:
				p := peerStore{id: pub, pub: pub, source: &wire.Peer{}, until: end, keep: rng.IntN(2) == 0}
				if adKind(kind) {
					p.ad = &wire.Signed{}
				} else if kind == wire.Kind_FRIEND {
					p.source, p.sealed = nil, make([]byte, 384)
				} else if rng.IntN(3) == 0 {
					p.http = []*wire.HttpSource{{Url: string(make([]byte, rng.IntN(256)))}}
				}
				s.putPeer(target, p, ip, now)
			default:
				r := &wire.Record{Expires: uint64(end.Unix())}
				switch kind {
				case wire.Kind_KEYWORD:
					r.File = &wire.FileInfo{Root: entry, Name: "x"}
				case wire.Kind_MEMBER:
					r.Member = &wire.SetRef{Set: entry}
				case wire.Kind_CLAIM:
					r.Claim = &wire.Claim{Zone: entry}
				}
				s.putSigned(target, pub, ip, &wire.Signed{Body: make([]byte, rng.IntN(800))}, r, 0, rng.IntN(6) == 0, now)
			}
			if step%100 == 0 {
				recount(t, s)
			}
		}
		recount(t, s)
		later := now.Add(30 * day)
		s.expire(later)
		s.pruneLedgers(later)
		s.pruneSites(later)
		recount(t, s)
		if s.count+s.units+s.ledgerCount+s.siteCount+len(s.usage)+len(s.held)+len(s.crowds)+len(s.boxes)+len(s.files) != 0 {
			t.Fatal("left after everything ended")
		}
	}
}

// Internal review 7, M1; name.md §4.2: a refused zone that gets in once the
// target has room keeps its sites and is refused no more, also when displaced
// and refused again.
func TestRefusedZoneTakesFreePlace(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	n := NewNode(Config{MaxRecords: 100000})
	target := recordTarget{ID{1}, wire.Kind_CLAIM}
	pubs := 0
	store := func(z byte, site int, end time.Duration, at time.Duration) wire.StoreResult {
		pubs++
		r := &wire.Record{Expires: in(now, end), Claim: &wire.Claim{Zone: bytes.Repeat([]byte{z}, 32)}}
		ip := netip.AddrFrom4([4]byte{byte(20 + site>>8), byte(site), 1, 1})
		return n.records.putSigned(target, [32]byte{byte(pubs), byte(pubs >> 8), 1}, ip, &wire.Signed{}, r, 0, false, now.Add(at))
	}
	for z := range 64 {
		for k := range 2 {
			end := 5 * day
			if z == 0 {
				end = time.Hour
			}
			if r := store(byte(z), 2*z+k, end, 0); r != stored {
				t.Fatal(z, r)
			}
		}
	}
	zone := [32]byte(bytes.Repeat([]byte{200}, 32))
	for i := range 2 {
		if r := store(200, 500+i, 5*day, time.Minute); r != full {
			t.Fatal(r)
		}
	}
	if r := store(200, 510, 5*day, 2*time.Hour); r != stored { // zone 0 has ended
		t.Fatal("room again:", r)
	}
	if got := len(n.records.sites[target][zone]); got != 3 || n.records.refused[target][zone] != nil {
		t.Fatal("sites of the zone that got in:", got)
	}
	recount(t, &n.records)
}

// Internal review 7, M3: a near-maximum record weighs what it takes, one
// address range is held to its share of memory, and the store to its room.
func TestStoreMemoryBounded(t *testing.T) {
	now := time.Now()
	n := NewNode(Config{MaxRecords: 1600})
	put := func(i int, ip netip.Addr) wire.StoreResult {
		url := string(bytes.Repeat([]byte{'u'}, 250))
		three := slices.Repeat([]*wire.HttpSource{{Url: url, Hashes: url}}, 3)
		p := peerStore{id: [32]byte{byte(i), byte(i >> 8), 1}, source: &wire.Peer{}, http: three, links: three}
		return n.records.putPeer(recordTarget{ID{byte(i), byte(i >> 8)}, wire.Kind_SOURCE}, p, ip, now)
	}
	one := netip.MustParseAddr("8.1.1.1")
	held := 0
	for i := range 1600 {
		if put(i, one) == stored {
			held++
		}
	}
	if held == 0 || n.records.units > n.records.maxUnits()/2+8 {
		t.Fatalf("one host holds %d of %d units", n.records.units, n.records.maxUnits())
	}
	results := map[wire.StoreResult]int{}
	for i := range 3000 {
		results[put(2000+i, netip.AddrFrom4([4]byte{byte(20 + i%200), 1, 1, 1}))]++
	}
	if n.records.units > n.records.maxUnits() || results[wire.StoreResult_BUSY] == 0 {
		t.Fatal("over the store's room:", n.records.units, results)
	}
	if a := find(n, wire.Kind_SOURCE, ID{}, 0, now); len(a.Http) != 3 || len(a.Links) != 3 {
		t.Fatal(len(a.Http), len(a.Links))
	}
	recount(t, &n.records)
}

// At most 16 http and links per answer (http-source.md §2, hoster.md §2).
func TestAnswerLinksBounded(t *testing.T) {
	n := NewNode(Config{MaxRecords: 1600})
	now := time.Now()
	for i := range 10 {
		three := slices.Repeat([]*wire.HttpSource{{Url: "https://a"}}, 3)
		p := peerStore{id: [32]byte{byte(i)}, source: &wire.Peer{}, http: three, links: three}
		if r := n.records.putPeer(recordTarget{ID{1}, wire.Kind_SOURCE}, p, siteAddr(i), now); r != stored {
			t.Fatal(i, r)
		}
	}
	if a := find(n, wire.Kind_SOURCE, ID{1}, 0, now); len(a.Sources) != 10 || len(a.Http) != 16 || len(a.Links) != 16 {
		t.Fatal(len(a.Sources), len(a.Http), len(a.Links))
	}
}

// Internal review 7, M4: the counts per host and site of a crowded target
// give the answer a walk over it gives.
func TestCrowdMatchesWalk(t *testing.T) {
	s := &NewNode(Config{MaxRecords: 100000}).records
	now := time.Now()
	target := recordTarget{ID{1}, wire.Kind_SOURCE}
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 3000 {
		ip := netip.AddrFrom4([4]byte{8, byte(rng.IntN(20)), 1, byte(rng.IntN(6))})
		key := recordKey{pub: [32]byte{byte(rng.IntN(250)), byte(rng.IntN(3))}}
		fast := s.overTarget(target, key, groups(ip))
		crowd := s.crowds[target]
		delete(s.crowds, target)
		if slow := s.overTarget(target, key, groups(ip)); slow != fast {
			t.Fatal(i, fast, slow)
		}
		if crowd != nil {
			s.crowds[target] = crowd
		}
		s.putPeer(target, peerStore{id: key.pub, source: &wire.Peer{}}, ip, now.Add(time.Duration(i)*time.Minute))
	}
	if s.crowds[target] == nil {
		t.Fatal("no crowded target tested")
	}
	recount(t, s)
}

// Internal review 7, M5: cycling through the hosts of one site over every kind
// leaves new addresses a bucket of their own.
func TestOneSiteCannotUseUpRateBuckets(t *testing.T) {
	r := &storeRate{search: true}
	now := time.Now()
	for i := range 3000 {
		ip := netip.AddrFrom16([16]byte{0x2a, 1, 0, 0, 0, 0, byte(i >> 8), byte(i)})
		for kind := wire.Kind_SOURCE; kind <= wire.Kind_SVC; kind++ {
			r.take(ip, kind, now)
		}
	}
	for i := range 100 {
		if wait := r.take(netip.AddrFrom4([4]byte{byte(20 + i), 1, 1, 1}), wire.Kind_SOURCE, now); wait != 0 {
			t.Fatal("a new host was refused:", i, wait)
		}
	}
	if r.sizes[levelHost] >= maxRateBuckets {
		t.Fatal("host buckets used up:", r.sizes[levelHost])
	}
}

// ip-diversity.md §1: a private host of a named network meets no row of §2.4.
func TestPrivateSitesExemptFromEntryQuota(t *testing.T) {
	now := time.Now()
	n := NewNode(Config{MaxRecords: 100000, Named: true})
	target := recordTarget{ID{1}, wire.Kind_ALIAS}
	for i := range 20 {
		r := &wire.Record{Expires: in(now, day), Alias: &wire.Alias{Root: bytes.Repeat([]byte{byte(i)}, 32)}}
		if got := n.records.putSigned(target, [32]byte{byte(i + 1)}, netip.MustParseAddr("10.0.0.1"), &wire.Signed{}, r, 0, false, now); got != stored {
			t.Fatal(i, got)
		}
	}
}

// An index node drops the extension records of a router's store file: it
// answers those kinds as not responsible (§11).
func TestIndexDropsExtensionRecords(t *testing.T) {
	now := time.Now()
	key := newKey(t)
	file := checkpoint.File{Key: key, Network: "test", Purpose: "kad-index", Path: filepath.Join(t.TempDir(), "store")}
	router := NewNode(Config{MaxRecords: 1000})
	router.records.putMail(recordTarget{ID{1}, wire.Kind_MAIL}, make([]byte, 1024), siteAddr(1), now)
	router.records.putSource(recordTarget{ID{1}, wire.Kind_SOURCE}, &wire.Peer{Id: make([]byte, 16), Ep4: []byte{8, 8, 8, 8, 1, 1}}, "", siteAddr(1), now)
	if err := router.SaveIndex(file, now); err != nil {
		t.Fatal(err)
	}
	index := NewNode(Config{MaxRecords: 1000, Index: true})
	if err := index.LoadIndex(file, now); err != nil || index.records.count != 1 {
		t.Fatal(err, index.records.count)
	}
	if !proto.Equal(find(index, wire.Kind_MAIL, ID{1}, 0, now), &wire.KadAnswer{}) {
		t.Fatal("mail at an index node")
	}
}
