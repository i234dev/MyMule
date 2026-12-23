package kad

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"
	"time"

	wire "mymule/ed3k/proto"
)

func keywordRecord(root byte, expires time.Time) *wire.Record {
	return &wire.Record{Expires: uint64(expires.Unix()), File: &wire.FileInfo{Name: "example.txt", Root: bytes.Repeat([]byte{root}, 32), Size: 1}}
}

func siteAddr(i int) netip.Addr { return netip.AddrFrom4([4]byte{8, byte(i), byte(i), 1}) }

func keptSites(n *Node, target recordTarget, now time.Time) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range n.records.set(target, now) {
		out = append(out, r.site)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

// Review K1: a fourth site is answered STORED, never DECLINED, and the three
// kept places follow the keep rank, whatever the order of arrival.
func TestKeywordKeepRank(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	target := recordTarget{KeywordTarget("example", 0), wire.Kind_KEYWORD}
	var secret [32]byte
	secret[0] = 7
	var root [32]byte
	root[0] = 1
	ranks := func(n *Node) []netip.Prefix {
		sites := []netip.Prefix{}
		for i := range 5 {
			sites = append(sites, groups(siteAddr(i)).site)
		}
		slices.SortFunc(sites, func(a, b netip.Prefix) int {
			ra, rb := n.records.keepRank(target.target, [32]byte(bytes.Repeat([]byte{1}, 32)), a), n.records.keepRank(target.target, [32]byte(bytes.Repeat([]byte{1}, 32)), b)
			return bytes.Compare(ra[:], rb[:])
		})
		best := sites[:3]
		slices.SortFunc(best, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
		return best
	}
	for _, order := range [][]int{{0, 1, 2, 3, 4}, {4, 3, 2, 1, 0}, {2, 4, 0, 3, 1}} {
		n := NewNode(Config{Index: true})
		n.records.secret, n.records.rotate = secret, now.Add(time.Hour)
		for _, i := range order {
			result := n.records.putSigned(target, [32]byte{byte(i + 1)}, siteAddr(i), &wire.Signed{}, keywordRecord(1, now.Add(48*time.Hour)), 0, false, now)
			if result != wire.StoreResult_STORED {
				t.Fatalf("site %d: %v", i, result)
			}
		}
		if got, want := keptSites(n, target, now), ranks(n); !slices.Equal(got, want) {
			t.Fatalf("order %v kept %v, want %v", order, got, want)
		}
	}
}

func TestKeywordSameSiteAndShortExpires(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	target := recordTarget{KeywordTarget("example", 0), wire.Kind_KEYWORD}
	n := NewNode(Config{Index: true})
	put := func(pub byte, site int, expires time.Duration, forwarded bool) wire.StoreResult {
		return n.records.putSigned(target, [32]byte{pub}, siteAddr(site), &wire.Signed{}, keywordRecord(1, now.Add(expires)), 0, forwarded, now)
	}
	if put(1, 1, 7*24*time.Hour, false) != wire.StoreResult_STORED {
		t.Fatal("first")
	}
	// Rule 2: another publisher of the same site replaces that site's record.
	if put(2, 1, 6*24*time.Hour, false) != wire.StoreResult_STORED || len(n.records.set(target, now)) != 1 {
		t.Fatal("same site did not replace")
	}
	if _, found := n.records.set(target, now)[recordKey{pub: [32]byte{2}, root: [32]byte(bytes.Repeat([]byte{1}, 32))}]; !found {
		t.Fatal("new publisher not kept")
	}
	// Short expires never evicts a longer-lived record of the same site.
	if put(3, 1, 25*time.Hour, false) != wire.StoreResult_STORED {
		t.Fatal("short record answered")
	}
	if _, found := n.records.set(target, now)[recordKey{pub: [32]byte{3}, root: [32]byte(bytes.Repeat([]byte{1}, 32))}]; found {
		t.Fatal("short expires evicted a kept record")
	}
	put(4, 2, 7*24*time.Hour, false)
	put(5, 3, 7*24*time.Hour, false)
	// Filled to three. A forwarded Store never displaces another publisher's
	// record of another site and adds no site: REJECTED whether it ranks
	// better or gets no place (§10.8, 68fb333). A plain one without a place
	// is answered STORED.
	worst := [32]byte{}
	for _, r := range n.records.set(target, now) {
		if rank := n.records.keepRank(target.target, r.root, r.site); bytes.Compare(rank[:], worst[:]) > 0 {
			worst = rank
		}
	}
	root := [32]byte(bytes.Repeat([]byte{1}, 32))
	var better, worse netip.Addr
	for i := 0; i < 1<<16 && (!better.IsValid() || !worse.IsValid()); i++ {
		ip := netip.AddrFrom4([4]byte{9, byte(i >> 8), byte(i), 1})
		rank := n.records.keepRank(target.target, root, groups(ip).site)
		if bytes.Compare(rank[:], worst[:]) < 0 {
			better = ip
		} else {
			worse = ip
		}
	}
	for i, ip := range []netip.Addr{better, worse} {
		if got := n.records.putSigned(target, [32]byte{byte(20 + i)}, ip, &wire.Signed{}, keywordRecord(1, now.Add(7*24*time.Hour)), 0, true, now); got != wire.StoreResult_REJECTED {
			t.Fatalf("forwarded record %d answered %v", i, got)
		}
	}
	if got := n.records.putSigned(target, [32]byte{30}, worse, &wire.Signed{}, keywordRecord(1, now.Add(7*24*time.Hour)), 0, false, now); got != wire.StoreResult_STORED || len(n.records.set(target, now)) != 3 {
		t.Fatalf("unkept record answered %v", got)
	}
}

// Review K7: a short expires does not give a publisher's quota back early.
func TestKeywordQuotaOutlivesShortExpires(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	target := recordTarget{KeywordTarget("example", 0), wire.Kind_KEYWORD}
	n := NewNode(Config{Index: true})
	pub := [32]byte{9}
	ip := netip.MustParseAddr("8.8.8.8")
	for i := range ruleOf(wire.Kind_KEYWORD).perKey {
		body := &wire.Record{Expires: uint64(now.Add(25 * time.Hour).Unix()), File: &wire.FileInfo{Name: "example", Root: []byte{byte(i), byte(i >> 8), 30: 0, 31: 0}, Size: 1}}
		if r := n.records.putSigned(target, pub, ip, &wire.Signed{}, body, 0, false, now); r != wire.StoreResult_STORED {
			t.Fatal(i, r)
		}
	}
	extra := &wire.Record{File: &wire.FileInfo{Name: "example", Root: bytes.Repeat([]byte{0xff}, 32), Size: 1}}
	later := now.Add(26 * time.Hour)
	extra.Expires = uint64(later.Add(25 * time.Hour).Unix())
	if r := n.records.putSigned(target, pub, ip, &wire.Signed{}, extra, 0, false, later); r != wire.StoreResult_REJECTED {
		t.Fatalf("quota recycled after short expires: %v", r)
	}
	afterHalf := now.Add(placedLifetime/2 + time.Minute)
	extra.Expires = uint64(afterHalf.Add(25 * time.Hour).Unix())
	if r := n.records.putSigned(target, pub, ip, &wire.Signed{}, extra, 0, false, afterHalf); r != wire.StoreResult_STORED {
		t.Fatalf("quota after half a lifetime: %v", r)
	}
}

func fillKeyQuota(t *testing.T, n *Node, target recordTarget, pub [32]byte, ip netip.Addr, expires time.Duration, now time.Time) {
	t.Helper()
	for i := range ruleOf(wire.Kind_KEYWORD).perKey {
		body := &wire.Record{Expires: uint64(now.Add(expires).Unix()), File: &wire.FileInfo{Name: "example", Root: []byte{byte(i), byte(i >> 8), 30: 0, 31: 0}, Size: 1}}
		if r := n.records.putSigned(target, pub, ip, &wire.Signed{}, body, 0, false, now); r != wire.StoreResult_STORED {
			t.Fatal(i, r)
		}
	}
}

// Review K16: a publisher at its limit re-storing a file that still counts
// for it (its record expired) adds no file and is not REJECTED.
func TestKeywordQuotaRestoreCountedFile(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	target := recordTarget{KeywordTarget("example", 0), wire.Kind_KEYWORD}
	n := NewNode(Config{Index: true})
	pub, ip := [32]byte{9}, netip.MustParseAddr("8.8.8.8")
	fillKeyQuota(t, n, target, pub, ip, 25*time.Hour, now)
	later := now.Add(26 * time.Hour)
	again := &wire.Record{Expires: uint64(later.Add(25 * time.Hour).Unix()), File: &wire.FileInfo{Name: "example", Root: make([]byte, 32), Size: 1}}
	if r := n.records.putSigned(target, pub, ip, &wire.Signed{}, again, 0, false, later); r != wire.StoreResult_STORED {
		t.Fatalf("re-store of a counted file: %v", r)
	}
}

// Review K22: the per-key limit is checked before rule 2 or 3 answers a
// record that gets no place STORED (§10.8).
func TestKeywordLimitBeforeNoPlace(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	target := recordTarget{KeywordTarget("example", 0), wire.Kind_KEYWORD}
	n := NewNode(Config{Index: true})
	pub, ip := [32]byte{9}, netip.MustParseAddr("8.8.8.8")
	fillKeyQuota(t, n, target, pub, ip, 7*24*time.Hour, now)
	// Another publisher of the same site holds file F for long.
	f := &wire.Record{Expires: uint64(now.Add(7 * 24 * time.Hour).Unix()), File: &wire.FileInfo{Name: "example", Root: bytes.Repeat([]byte{0xee}, 32), Size: 1}}
	if r := n.records.putSigned(target, [32]byte{1}, ip, &wire.Signed{}, f, 0, false, now); r != wire.StoreResult_STORED {
		t.Fatal(r)
	}
	// pub, at its limit, sends F with a short expires: rule 2 would give it
	// no place, but the limit comes first.
	short := &wire.Record{Expires: uint64(now.Add(25 * time.Hour).Unix()), File: f.File}
	if r := n.records.putSigned(target, pub, ip, &wire.Signed{}, short, 0, false, now); r != wire.StoreResult_REJECTED {
		t.Fatalf("over the key limit without a place answered %v", r)
	}
}
