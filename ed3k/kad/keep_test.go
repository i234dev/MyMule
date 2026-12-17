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
	// Fill to three, then a forwarded Store that would displace is REJECTED
	// when it ranks better; otherwise not kept and answered STORED.
	for site := 4; site < 40; site++ {
		worst := [32]byte{}
		for _, r := range n.records.set(target, now) {
			if rank := n.records.keepRank(target.target, r.root, r.site); bytes.Compare(rank[:], worst[:]) > 0 {
				worst = rank
			}
		}
		rank := n.records.keepRank(target.target, [32]byte(bytes.Repeat([]byte{1}, 32)), groups(siteAddr(site)).site)
		got := put(byte(site+10), site, 7*24*time.Hour, true)
		if bytes.Compare(rank[:], worst[:]) < 0 {
			if got != wire.StoreResult_REJECTED {
				t.Fatalf("forwarded displacement answered %v", got)
			}
			return
		}
		if got != wire.StoreResult_STORED {
			t.Fatalf("unkept forwarded record answered %v", got)
		}
	}
	t.Fatal("no better-ranked site found")
}

// Review K7: a short expires does not give a publisher's quota back early.
func TestKeywordQuotaOutlivesShortExpires(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	target := recordTarget{KeywordTarget("example", 0), wire.Kind_KEYWORD}
	n := NewNode(Config{Index: true})
	pub := [32]byte{9}
	ip := netip.MustParseAddr("8.8.8.8")
	for i := range keywordFilesPerKey {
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
	afterHalf := now.Add(keywordLifetime/2 + time.Minute)
	extra.Expires = uint64(afterHalf.Add(25 * time.Hour).Unix())
	if r := n.records.putSigned(target, pub, ip, &wire.Signed{}, extra, 0, false, afterHalf); r != wire.StoreResult_STORED {
		t.Fatalf("quota after half a lifetime: %v", r)
	}
}
