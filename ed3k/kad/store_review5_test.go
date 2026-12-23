package kad

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	wire "mymule/ed3k/proto"
)

// Internal review 5, item 1: one host replacing its own record of one file
// under a fresh publisher key each time (rule 2 of §10.8) leaves a per-key
// hold per store while the store holds one record. The share gate used to
// look at records only, so the ledger filled to 2 × capacity and every
// other publisher got BUSY on every keyword target for days. The host's
// holds now count against a share at every fill level.
func TestHoldCyclingBoundedPerHost(t *testing.T) {
	n := NewNode(Config{MaxRecords: 1600})
	now := time.Now().Truncate(time.Second)
	tg := recordTarget{KeywordTarget("example", 0), wire.Kind_KEYWORD}
	attacker := netip.MustParseAddr("8.1.1.1")
	for i := range 4000 {
		var pub [32]byte
		binary.BigEndian.PutUint32(pub[:], uint32(i)+1)
		n.records.putSigned(tg, pub, attacker, &wire.Signed{}, fileRecord(1, now.Add(7*24*time.Hour)), 0, false, now)
	}
	units := n.records.usage[usageKey{pool: poolSigned, prefix: groups(attacker).host}]
	if units > 1600 || n.records.ledgerCount > 1600+1 || n.records.count != 1 {
		t.Fatalf("one host: %d units, %d holds, %d records", units, n.records.ledgerCount, n.records.count)
	}
	honest := netip.MustParseAddr("9.9.9.9")
	other := recordTarget{KeywordTarget("honest", 0), wire.Kind_KEYWORD}
	if r := n.records.putSigned(other, [32]byte{1}, honest, &wire.Signed{}, fileRecord(7, now.Add(9*24*time.Hour)), 0, false, now.Add(48*time.Hour)); r != wire.StoreResult_STORED {
		t.Fatal("honest keyword store two days later:", r)
	}
}

// Once the ledger is half full the strict shares apply, even with few
// records held.
func TestRouterSharesOnLedgerOccupancy(t *testing.T) {
	n := NewNode(Config{MaxRecords: 1600})
	now := time.Now().Truncate(time.Second)
	tg := recordTarget{KeywordTarget("example", 0), wire.Kind_KEYWORD}
	// 1,600 holds from 16 hosts of distinct blocks, no record held.
	for i := range 1600 {
		var pub [32]byte
		binary.BigEndian.PutUint32(pub[:], uint32(i)+1)
		n.records.charge(tg, quotaKey{pub: pub}, now.Add(time.Hour), groups(netip.AddrFrom4([4]byte{byte(20 + i%16), 1, 1, 1})))
	}
	host := netip.MustParseAddr("8.1.1.1")
	stored := 0
	for i := range 200 {
		target := recordTarget{KeywordTarget("word", 0), wire.Kind_KEYWORD}
		target.target[15] = byte(i)
		if n.records.putSigned(target, [32]byte{1}, host, &wire.Signed{}, fileRecord(uint32(i), now.Add(48*time.Hour)), 0, false, now) == wire.StoreResult_STORED {
			stored++
		}
	}
	if stored != 1600/16 {
		t.Fatalf("a host stored %d keyword records with the ledger half full, want %d", stored, 1600/16)
	}
}

// Internal review 5, item 4: a host over its store-wide share is REJECTED
// before a target's room is judged (ip-diversity.md §2.4): no FULL, and no
// spill marker set for the target.
func TestShareBeforeTargetFull(t *testing.T) {
	now := time.Now()
	attacker := netip.MustParseAddr("7.7.7.7")
	n := NewNode(Config{Index: true, MaxRecords: 1 << 16})
	n.records.hostLimit = 4
	for i := range 4 {
		p := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{7, 7, 7, 7, 1, 1}}
		binary.BigEndian.PutUint32(p.Id, uint32(i)+1)
		if r := n.records.putSource(recordTarget{ID{0xF0, byte(i)}, wire.Kind_SOURCE}, p, "", attacker, now); r != wire.StoreResult_STORED {
			t.Fatal(r)
		}
	}
	source := recordTarget{ID{1}, wire.Kind_SOURCE}
	for i := range 10000 {
		ip := netip.AddrFrom4([4]byte{8, byte(i >> 8), byte(i), 1})
		p := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{8, 8, 8, 8, 1, 1}}
		binary.BigEndian.PutUint32(p.Id, uint32(i)+100)
		if r := n.records.putSource(source, p, "", ip, now); r != wire.StoreResult_STORED {
			t.Fatal(i, r)
		}
	}
	p := &wire.Peer{Id: make([]byte, 16), Ep4: []byte{7, 7, 7, 7, 1, 1}}
	if r := n.records.putSource(source, p, "", attacker, now); r != wire.StoreResult_REJECTED || n.records.spill[source].After(now) {
		t.Fatal("SOURCE over its share on a full target:", r)
	}
	note := recordTarget{ID{2}, wire.Kind_NOTE}
	body := func() *wire.Record {
		return &wire.Record{Expires: uint64(now.Add(48 * time.Hour).Unix()), Note: &wire.Note{}}
	}
	for i := range 64 {
		if r := n.records.putSigned(note, [32]byte{byte(i + 1)}, siteAddr(i+1), &wire.Signed{}, body(), 0, false, now); r != wire.StoreResult_STORED {
			t.Fatal(i, r)
		}
	}
	n.records.hostLimit = 0
	if r := n.records.putSigned(note, [32]byte{0xEE}, attacker, &wire.Signed{}, body(), 0, false, now); r != wire.StoreResult_REJECTED || n.records.spill[note].After(now) {
		t.Fatal("NOTE over its share on a full target:", r)
	}
}

// The ledger's holds count in the memory a store is sized for.
func TestCapacityIncludesHolds(t *testing.T) {
	memory := systemMemory()
	capacity := storeCapacity(0, false)
	if memory == 0 || capacity <= minStoreRecords || capacity >= maxStoreRecords {
		t.Skip("capacity at a bound")
	}
	if uint64(capacity)*(recordMemory+holdsPerRecord*holdMemory) > memory/storeMemory {
		t.Fatal("store with its holds exceeds its memory share", capacity)
	}
}
