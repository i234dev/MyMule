package kad

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/checkpoint"
	wire "mymule/ed3k/proto"
)

// Internal review 6, kad 2: a router's store at its default capacity, full
// of keyword records with their quota holds, is saved whole, far under the
// 48 MiB its signed JSON overran at some 40,600 records. The records carry
// signatures of a real one's size, not valid ones: LoadIndex would verify
// each, so the file is decoded here (TestCheckpointKeepsStoredOrder loads
// valid ones).
func TestCheckpointAtFullCapacity(t *testing.T) {
	key, _ := identity.GenerateNodeKey()
	file := checkpoint.File{Key: key, Network: "test", Purpose: "kad-index", Path: filepath.Join(t.TempDir(), "store")}
	now := time.Now().Truncate(time.Second)
	const capacity = minStoreRecords
	n := NewNode(Config{MaxRecords: capacity})
	words := []string{"some", "movie", "title", "part", "directors", "cut", "1080p", "x264"}
	sig := []*wire.Signature{{Alg: 1, Sig: make([]byte, 64)}}
	for i := range capacity {
		target := KeywordTarget(words[i%len(words)], 0)
		root := make([]byte, 32)
		root[0], root[1], root[2] = byte(i), byte(i>>8), byte(i>>16)
		body := &wire.Record{Expires: uint64(now.Add(7 * 24 * time.Hour).Unix()), File: &wire.FileInfo{
			Name: fmt.Sprintf("Some Movie Title Part %d Directors Cut 1080p x264 AAC-GROUP.mkv", i), Root: root, Ed2K: make([]byte, 16), Size: 1 << 30}}
		encoded, _ := proto.Marshal(body)
		pub := [32]byte{byte(i / ruleOf(wire.Kind_KEYWORD).perKey), byte(i / ruleOf(wire.Kind_KEYWORD).perKey >> 8), 1}
		ip := netip.AddrFrom4([4]byte{8, byte(i >> 8), byte(i), 1})
		stored := now.Add(time.Duration(i-capacity) * time.Millisecond)
		if r := n.records.putSigned(recordTarget{target, wire.Kind_KEYWORD}, pub, ip, &wire.Signed{Body: encoded, Sigs: sig}, body, 0, false, stored); r != wire.StoreResult_STORED {
			t.Fatal(i, r)
		}
	}
	if n.records.count != capacity {
		t.Fatal("held", n.records.count)
	}
	if err := n.SaveIndex(file, now); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(file.Path)
	t.Logf("%d records, %d holds: %d bytes, %d per record", n.records.count, n.records.ledgerCount, info.Size(), info.Size()/capacity)
	if info.Size() >= 48<<20 {
		t.Fatal("over the former limit:", info.Size())
	}
	file.MaxSize = indexFileSize(capacity)
	data, err := file.LoadBytes()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := decodeIndex(data)
	if err != nil || len(saved.Records) != capacity || len(saved.Quota) != n.records.ledgerCount {
		t.Fatal(err, len(saved.Records), len(saved.Quota))
	}
	var want, got []int64
	for _, set := range n.records.sets {
		for _, r := range set {
			want = append(want, r.stored.UnixNano())
		}
	}
	for _, r := range saved.Records {
		got = append(got, r.Stored.UnixNano())
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatal("stored times not saved")
	}
}

// Internal review 6, kad low: records come back over a restart with the
// time each was stored, so rule 2 of §10.8 still drops the one stored
// longest ago.
func TestCheckpointKeepsStoredOrder(t *testing.T) {
	key, _ := identity.GenerateNodeKey()
	file := checkpoint.File{Key: key, Network: "test", Purpose: "kad-index", Path: filepath.Join(t.TempDir(), "store")}
	now := time.Now().Truncate(time.Second)
	n := NewNode(Config{})
	target := KeywordTarget("example", 0)
	var root [32]byte
	for i := range 3 {
		publisher, _ := identity.GenerateNodeKey()
		body := &wire.Record{Expires: uint64(now.Add(7 * 24 * time.Hour).Unix()), File: &wire.FileInfo{Name: "example.txt", Root: root[:], Size: 1}}
		msg, err := SignRecord(publisher, wire.Kind_KEYWORD, target, 0, body)
		if err != nil {
			t.Fatal(err)
		}
		ip := netip.AddrFrom4([4]byte{8, 8, byte(i), 1})
		if r := n.records.putSigned(recordTarget{target, wire.Kind_KEYWORD}, [32]byte(publisher.Public()), ip, msg, body, 0, false, now.Add(-time.Duration(3-i)*time.Hour)); r != wire.StoreResult_STORED {
			t.Fatal(i, r)
		}
	}
	if err := n.SaveIndex(file, now); err != nil {
		t.Fatal(err)
	}
	restored := NewNode(Config{})
	if err := restored.LoadIndex(file, now); err != nil {
		t.Fatal(err)
	}
	tg := recordTarget{target, wire.Kind_KEYWORD}
	if len(restored.records.sets[tg]) != 3 {
		t.Fatal("restored", len(restored.records.sets[tg]))
	}
	for k, r := range n.records.sets[tg] {
		if got := restored.records.sets[tg][k].stored; !got.Equal(r.stored) {
			t.Fatal("stored", got, "want", r.stored)
		}
	}
}

// Internal review 6, kad 2: the size limit of the kad-index checkpoint
// grows with capacity and bounds the largest entries; an index node of
// 524,288 records fits in it.
func TestCheckpointSizeLimit(t *testing.T) {
	big := savedIndex{
		Records: []savedRecord{{Kind: wire.Kind_KEYWORD, Host: netip.MustParseAddr("2001:db8::1"), Expires: time.Now(), Stored: time.Now(),
			Name: string(make([]byte, 255)), Data: make([]byte, maxSignedSize+40), Level: 15, Forwarded: true}},
		Spill: []savedSpill{{Kind: wire.Kind_KEYWORD, Until: time.Now()}},
		Quota: []savedQuota{{Kind: wire.Kind_KEYWORD, Site: netip.MustParsePrefix("2001:db8:1::/48"), Until: time.Now(), Host: netip.MustParseAddr("2001:db8::1")},
			{Kind: wire.Kind_KEYWORD, Until: time.Now(), Host: netip.MustParseAddr("2001:db8::1")}},
	}
	empty := len(savedIndex{}.encode())
	if size := len(big.encode()) - empty; size > savedRecordSize+holdsPerRecord*savedQuotaSize+savedSpillSize {
		t.Fatal("entry size", size)
	}
	if indexFileSize(minIndexRecords) <= indexFileSize(minStoreRecords) {
		t.Fatal("limit not sized from capacity")
	}
	decoded, err := decodeIndex(big.encode())
	if err != nil || len(decoded.Records) != 1 || decoded.Records[0].Name != big.Records[0].Name || !decoded.Records[0].Forwarded ||
		decoded.Quota[0].Site != big.Quota[0].Site || decoded.Quota[1].Site.IsValid() || !decoded.Spill[0].Until.Equal(big.Spill[0].Until) {
		t.Fatal(err, decoded)
	}
	encoded := big.encode()
	for cut := range len(encoded) {
		if _, err := decodeIndex(encoded[:cut]); err == nil {
			t.Fatal("truncated checkpoint decoded at", cut)
		}
	}
}

// The JSON checkpoint of unreleased builds is dropped once, not an error
// that stops the node.
func TestCheckpointOldFormatDropped(t *testing.T) {
	key, _ := identity.GenerateNodeKey()
	file := checkpoint.File{Key: key, Network: "test", Purpose: "kad-index", Path: filepath.Join(t.TempDir(), "store")}
	if err := file.Save(map[string]any{"Records": []any{}}); err != nil {
		t.Fatal(err)
	}
	n := NewNode(Config{})
	if err := n.LoadIndex(file, time.Now()); err != nil || n.records.count != 0 {
		t.Fatal(err, n.records.count)
	}
}
