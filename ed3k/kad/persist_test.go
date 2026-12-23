package kad

import (
	"encoding/binary"
	"mymule/ed3k/identity"
	"mymule/ed3k/internal/checkpoint"
	wire "mymule/ed3k/proto"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIndexRestart(t *testing.T) {
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	file := checkpoint.File{Key: key, Network: "test", Purpose: "index", Path: filepath.Join(t.TempDir(), "index")}
	now := time.Now().Truncate(time.Second)
	n := NewNode(Config{Index: true})
	ip := netip.MustParseAddr("8.8.8.8")
	p := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{8, 8, 8, 8, 1, 1}}
	source := recordTarget{ID{1}, wire.Kind_SOURCE}
	n.records.putSource(source, p, "test", ip, now)
	target := KeywordTarget("example", 3)
	body := &wire.Record{Expires: uint64(now.Add(24 * time.Hour).Unix()), File: &wire.FileInfo{Name: "example.txt", Root: make([]byte, 32), Size: 10}}
	msg, err := SignRecord(key, wire.Kind_KEYWORD, target, 3, body)
	if err != nil {
		t.Fatal(err)
	}
	n.records.putSigned(recordTarget{target, wire.Kind_KEYWORD}, [32]byte(key.Public()), ip, msg, body, 3, false, now)
	if err = n.SaveIndex(file, now); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		age   time.Duration
		count int
	}{{time.Hour, 2}, {5 * time.Hour, 1}, {25 * time.Hour, 0}} {
		n = NewNode(Config{Index: true})
		if err = n.LoadIndex(file, now.Add(test.age)); err != nil || n.records.count != test.count {
			t.Fatal(err, n.records.count)
		}
		if test.count == 2 {
			a := new(wire.KadAnswer)
			n.records.search(source, &wire.Query{}, a, now.Add(5*time.Hour))
			if len(a.Sources) != 0 {
				t.Fatal("restart renewed source")
			}
		}
	}
	other := file
	other.Network = "wrong"
	if n.LoadIndex(other, now) == nil {
		t.Fatal("cross-network import")
	}
	buf, _ := os.ReadFile(file.Path)
	buf[len(buf)-2] ^= 1
	if err = os.WriteFile(file.Path, buf, 0600); err != nil {
		t.Fatal(err)
	}
	if n.LoadIndex(file, now) == nil {
		t.Fatal("changed checkpoint")
	}
}

func TestAddressQuotaAcrossTargets(t *testing.T) {
	n := NewNode(Config{Index: true, MaxRecords: 2048 * 4}) // a host holds 1/4 at an index node
	now := time.Now()
	ip := netip.MustParseAddr("8.8.8.8")
	p := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{8, 8, 8, 8, 1, 1}}
	for i := range 2048 {
		if n.records.putSource(recordTarget{ID{byte(i), byte(i >> 8)}, wire.Kind_SOURCE}, p, "", ip, now) != wire.StoreResult_STORED {
			t.Fatal(i)
		}
	}
	extra := recordTarget{ID{0, 8}, wire.Kind_SOURCE}
	if n.records.putSource(extra, p, "", ip, now) != wire.StoreResult_REJECTED {
		t.Fatal("exceeded publisher quota")
	}
	if n.records.putSource(extra, p, "", ip, now.Add(6*time.Hour)) != wire.StoreResult_STORED {
		t.Fatal("expired quota")
	}
}

func TestFullNotesAndSpillLifetime(t *testing.T) {
	n := NewNode(Config{Index: true})
	now := time.Now()
	target := recordTarget{ID{1}, wire.Kind_NOTE}
	for i := range 65 {
		pub := [32]byte{byte(i)}
		ip := netip.AddrFrom4([4]byte{8, 8, byte(i), 1})
		body := &wire.Record{Expires: uint64(now.Add(time.Hour).Unix()), Note: &wire.Note{}}
		result := n.records.putSigned(target, pub, ip, &wire.Signed{}, body, 0, false, now)
		if i < 64 && result != wire.StoreResult_STORED || i == 64 && result != wire.StoreResult_FULL {
			t.Fatal(i, result)
		}
	}
	a := new(wire.KadAnswer)
	n.records.status(target, a, now.Add(24*time.Hour))
	if !a.Spill {
		t.Fatal("missing spill")
	}
	n.records.status(target, a, now.Add(7*24*time.Hour))
	if a.Spill {
		t.Fatal("stale spill")
	}
}

// Review K15: one record that no longer passes admission is skipped; the
// rest of the saved index loads.
func TestIndexRestartSkipsStaleRecord(t *testing.T) {
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	file := checkpoint.File{Key: key, Network: "test", Purpose: "index", Path: filepath.Join(t.TempDir(), "index")}
	now := time.Now().Truncate(time.Second)
	n := NewNode(Config{Index: true})
	ip := netip.MustParseAddr("8.8.8.8")
	n.records.putSource(recordTarget{ID{1}, wire.Kind_SOURCE}, &wire.Peer{Id: make([]byte, 16), Ep4: []byte{8, 8, 8, 8, 1, 1}}, "", ip, now)
	target := KeywordTarget("example", 0)
	body := &wire.Record{Expires: uint64(now.Add(24 * time.Hour).Unix()), File: &wire.FileInfo{Name: "example.txt", Root: make([]byte, 32), Size: 10}}
	msg, err := SignRecord(key, wire.Kind_KEYWORD, target, 0, body)
	if err != nil {
		t.Fatal(err)
	}
	n.records.putSigned(recordTarget{target, wire.Kind_KEYWORD}, [32]byte(key.Public()), ip, msg, body, 0, false, now)
	if err = n.SaveIndex(file, now); err != nil {
		t.Fatal(err)
	}
	// The clock went back an hour: the source record now ends more than a
	// lifetime ahead and fails admission; the keyword record still loads.
	n = NewNode(Config{Index: true})
	if err = n.LoadIndex(file, now.Add(-time.Hour)); err != nil || n.records.count != 1 {
		t.Fatal(err, n.records.count)
	}
}

// Review nit (persist.go): a reload keeps each quota hold's end instead of
// charging it anew from the time of the reload.
func TestIndexRestartKeepsHoldEnds(t *testing.T) {
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	file := checkpoint.File{Key: key, Network: "test", Purpose: "index", Path: filepath.Join(t.TempDir(), "index")}
	now := time.Now().Truncate(time.Second)
	n := NewNode(Config{Index: true})
	ip := netip.MustParseAddr("8.8.8.8")
	target := recordTarget{KeywordTarget("example", 0), wire.Kind_KEYWORD}
	body := &wire.Record{Expires: uint64(now.Add(24 * time.Hour).Unix()), File: &wire.FileInfo{Name: "example.txt", Root: make([]byte, 32), Size: 10}}
	msg, err := SignRecord(key, wire.Kind_KEYWORD, target.target, 0, body)
	if err != nil {
		t.Fatal(err)
	}
	if r := n.records.putSigned(target, [32]byte(key.Public()), ip, msg, body, 0, false, now); r != wire.StoreResult_STORED {
		t.Fatal(r)
	}
	if err = n.SaveIndex(file, now); err != nil {
		t.Fatal(err)
	}
	n = NewNode(Config{Index: true})
	if err = n.LoadIndex(file, now.Add(time.Hour)); err != nil || n.records.count != 1 || n.records.ledgerCount != 2 {
		t.Fatal(err, n.records.count, n.records.ledgerCount)
	}
	want := now.Add(placedLifetime / 2)
	for k, h := range n.records.ledgers[target] {
		if !h.until.Equal(want) || h.g.host != groups(ip).host {
			t.Fatalf("hold %v ends %v (want %v), host %v", k, h.until, want, h.g.host)
		}
	}
	// The per-key hold counts once for the record; the per-site hold
	// beside it does not (review K41).
	if n.records.usage[usageKey{pool: poolSigned, prefix: groups(ip).host}] != 1 {
		t.Fatal("holds not counted for their host", n.records.usage)
	}
}

func TestIndexRestartWithSmallerCapacity(t *testing.T) {
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	file := checkpoint.File{Key: key, Network: "test", Purpose: "index", Path: filepath.Join(t.TempDir(), "index")}
	now := time.Now().Truncate(time.Second)
	n := NewNode(Config{Index: true, MaxRecords: 32})
	for i := range 3 {
		ip := netip.AddrFrom4([4]byte{8, byte(i + 1), 8, 8})
		p := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{8, byte(i + 1), 8, 8, 1, 1}}
		target := recordTarget{ID{byte(i + 1)}, wire.Kind_SOURCE}
		if result := n.records.putSource(target, p, "test", ip, now); result != wire.StoreResult_STORED {
			t.Fatal(result)
		}
	}
	for i := range 5 {
		target := recordTarget{ID{byte(i + 1)}, wire.Kind_KEYWORD}
		n.records.spill[target] = now.Add(4 * time.Hour)
		n.records.charge(target, quotaKey{pub: [32]byte{byte(i + 1)}}, now.Add(4*time.Hour), groups(netip.AddrFrom4([4]byte{9, byte(i + 1), 1, 1})))
	}
	if err := n.SaveIndex(file, now); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		age  time.Duration
		want int
	}{{6 * time.Hour, 0}, {time.Hour, 2}} {
		smaller := NewNode(Config{Index: true, MaxRecords: 2})
		if err := smaller.LoadIndex(file, now.Add(test.age)); err != nil || smaller.records.count != test.want {
			t.Errorf("after %v got %d records, want %d, error %v", test.age, smaller.records.count, test.want, err)
		}
		if got := len(smaller.records.spill); got != test.want {
			t.Errorf("restored %d spill markers, want %d", got, test.want)
		}
		if got := smaller.records.ledgerCount; got != 2*test.want {
			t.Errorf("restored %d holds, want %d", got, 2*test.want)
		}
	}
}

// Internal review 5, item 3: a restart keeps every record held, also those
// of a host over the share that applies once the store is half full
// (§10.3 Restart); only the capacity bounds it.
func TestRestartKeepsRecordsOverShare(t *testing.T) {
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	file := checkpoint.File{Key: key, Network: "test", Purpose: "index", Path: filepath.Join(t.TempDir(), "index")}
	now := time.Now().Truncate(time.Second)
	n := NewNode(Config{MaxRecords: 1600})
	put := func(ip netip.Addr, count int) {
		for range count {
			i := n.records.count
			p := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{8, 8, 8, 8, 1, 1}}
			binary.BigEndian.PutUint32(p.Id, uint32(i))
			if r := n.records.putSource(recordTarget{ID{byte(i), byte(i >> 8)}, wire.Kind_SOURCE}, p, "", ip, now); r != wire.StoreResult_STORED {
				t.Fatal(i, r)
			}
		}
	}
	put(netip.MustParseAddr("8.1.1.1"), 400)
	put(netip.MustParseAddr("9.1.1.1"), 400)
	put(netip.MustParseAddr("12.1.1.1"), 100)
	// A keyword record and its holds come back too.
	target := KeywordTarget("example", 0)
	body := &wire.Record{Expires: uint64(now.Add(24 * time.Hour).Unix()), File: &wire.FileInfo{Name: "example.txt", Root: make([]byte, 32), Size: 10}}
	msg, err := SignRecord(key, wire.Kind_KEYWORD, target, 0, body)
	if err != nil {
		t.Fatal(err)
	}
	if r := n.records.putSigned(recordTarget{target, wire.Kind_KEYWORD}, [32]byte(key.Public()), netip.MustParseAddr("13.1.1.1"), msg, body, 0, false, now); r != wire.StoreResult_STORED {
		t.Fatal(r)
	}
	if err := n.SaveIndex(file, now); err != nil {
		t.Fatal(err)
	}
	for range 5 { // map order differs between runs
		restarted := NewNode(Config{MaxRecords: 1600})
		if err := restarted.LoadIndex(file, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if restarted.records.count != 901 || restarted.records.ledgerCount != 2 ||
			restarted.records.usage[usageKey{pool: poolSource, prefix: groups(netip.MustParseAddr("8.1.1.1")).host}] != 400 {
			t.Fatalf("restored %d of 901 records, %d holds", restarted.records.count, restarted.records.ledgerCount)
		}
	}
	// Capacity still bounds it.
	smaller := NewNode(Config{MaxRecords: 500})
	if err := smaller.LoadIndex(file, now.Add(time.Minute)); err != nil || smaller.records.count != 500 {
		t.Fatal(err, smaller.records.count)
	}
}
