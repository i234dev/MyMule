package kad

import (
	"net/netip"
	"testing"
	"time"
)

func publicContact(id byte, ip string) Contact {
	return Contact{ID{id}, netip.AddrPortFrom(netip.MustParseAddr(ip), 4662)}
}

// Review K47, §10.2 Contacts that dialled in: a thin table hands its
// dialled-in ROUTERs over for a check, a few per sweep, of one address
// group no more than a bucket takes, and none it would not insert; a table
// that is no longer thin hands over none.
func TestThinTableTakesDialIns(t *testing.T) {
	now := time.Now()
	table := NewTable(ID{0xff}, false, false)
	add := func(c Contact) {
		table.mu.Lock()
		defer table.mu.Unlock()
		table.learn(c.ID, true, now)
		table.queueDialIn(dialInCandidate{contact: c, at: now})
	}
	add(publicContact(1, "20.0.0.1"))
	add(publicContact(2, "20.0.0.1")) // same host
	add(publicContact(3, "20.0.0.2"))
	add(publicContact(4, "20.0.0.3")) // third of one site
	add(publicContact(5, "20.0.1.1"))
	add(publicContact(6, "20.0.2.1"))
	add(publicContact(7, "20.0.3.1")) // fifth of one block
	add(publicContact(8, "21.0.0.1"))
	add(publicContact(9, "127.0.0.1")) // no acceptable address
	add(Contact{table.id, netip.MustParseAddrPort("22.0.0.1:1")})
	var got []byte
	for _, limit := range []int{3, 10} {
		out := table.takeDialIns(now, limit)
		if len(out) > limit {
			t.Fatal("over the sweep's limit:", len(out))
		}
		for _, c := range out {
			got = append(got, c.ID[0])
		}
	}
	if string(got) != string([]byte{1, 3, 5, 6, 8}) {
		t.Fatal("checked", got)
	}
	if out := table.takeDialIns(now, 10); len(out) != 0 {
		t.Fatal("checked twice", out)
	}

	// Five dialled-in contacts fill the bucket's share: a sixth is not
	// dialled at all.
	full := NewTable(ID{}, false, true)
	for i := range bucketSize / 2 {
		ep := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), 1)
		if !full.insert(tableEntry{contact: Contact{ID{0x80, byte(i)}, ep}, dialedIn: true}) {
			t.Fatal("insert")
		}
	}
	sixth := Contact{ID{0x80, 99}, netip.MustParseAddrPort("10.0.0.99:1")}
	other := Contact{ID{0x40, 99}, netip.MustParseAddrPort("10.0.0.98:1")}
	full.mu.Lock()
	for _, c := range []Contact{sixth, other} {
		full.learn(c.ID, true, now)
		full.queueDialIn(dialInCandidate{contact: c, at: now})
	}
	full.mu.Unlock()
	if out := full.takeDialIns(now, 10); len(out) != 1 || out[0] != other {
		t.Fatal("dialled-in share not applied before dialling:", out)
	}

	// No longer thin.
	full.mu.Lock()
	full.queueDialIn(dialInCandidate{contact: other, at: now})
	for i := range thinTable {
		full.insert(tableEntry{contact: Contact{ID{0x20, byte(i)}, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 1, byte(i + 1)}), 1)}})
	}
	full.mu.Unlock()
	if out := full.takeDialIns(now, 10); len(out) != 0 || len(full.dialIns) != 0 {
		t.Fatal("full table still checks dial-ins", out)
	}
}

// Review K47: checks of dialled-in contacts are bounded over an hour, per
// node ID, per address group and in all.
func TestDialInCheckLimits(t *testing.T) {
	now := time.Now()
	var x dialInChecks
	count := func(ip func(i int) string, n int) (ok int) {
		x.at = nil
		for i := range n {
			if x.admit(Contact{ID{byte(i), byte(i >> 8), 1}, netip.AddrPortFrom(netip.MustParseAddr(ip(i)), 1)}, false, now) {
				ok++
			}
		}
		return ok
	}
	addr := func(a, b, c, d int) string {
		return netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c), byte(d)}).String()
	}
	for _, test := range []struct {
		name string
		ip   func(int) string
		want int
	}{
		{"one host", func(int) string { return "20.0.0.1" }, dialInHost},
		{"one site", func(i int) string { return addr(20, 0, 0, i+1) }, dialInSite},
		{"one block", func(i int) string { return addr(20, 0, i, 1) }, dialInBlock},
	} {
		if got := count(test.ip, 100); got != test.want {
			t.Errorf("%s: %d checks, want %d", test.name, got, test.want)
		}
	}
	if got := count(func(i int) string { return addr(20+i>>8, i, 0, 1) }, maxDialInChecks+50); got != maxDialInChecks {
		t.Fatalf("%d checks in all, want %d", got, maxDialInChecks)
	}
	c := publicContact(7, "20.0.0.1")
	x.at = nil
	if !x.admit(c, false, now) || x.admit(c, false, now.Add(59*time.Minute)) || !x.admit(c, false, now.Add(time.Hour)) {
		t.Fatal("one check per node ID and hour")
	}
}
