package transfer

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/checkpoint"
)

// X13: unproven faults are kept in memory only, once per source and file,
// and a full table evicts old records instead of dropping new strikes.
func TestPenaltyStorageBounds(t *testing.T) {
	key, _ := identity.GenerateNodeKey()
	path := filepath.Join(t.TempDir(), "state")
	f := checkpoint.File{Key: key, Network: "test", Purpose: "penalties", Path: path}
	d, err := NewDownloader(f, false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	id := uploadID{peer: nodeID{1}}
	for range 3 {
		if _, err := d.record(id, netip.Addr{}, false, now); err != nil {
			t.Fatal(err)
		}
	}
	if len(d.records) != 1 {
		t.Fatal("repeated skips stored", len(d.records))
	}
	reloaded, err := NewDownloader(f, false)
	if err != nil || len(reloaded.records) != 0 {
		t.Fatal("skip written to disk", err)
	}
	d = &Downloader{}
	for i := range maxSkips + 1 {
		d.record(uploadID{peer: nodeID{byte(i), byte(i >> 8), 1}}, netip.Addr{}, false, now.Add(time.Duration(i)*time.Millisecond))
	}
	if len(d.records) != maxSkips || d.allowed(uploadID{peer: nodeID{0, maxSkips >> 8, 1}}, now.Add(time.Second)) {
		t.Fatal("newest skip dropped", len(d.records))
	}
	for i := range maxStrikes {
		d.records = append(d.records, penalty{Peer: nodeID{byte(i), byte(i >> 8), 2}, Strike: now.Add(-time.Hour), SkipUntil: now.Add(3 * time.Hour)})
	}
	p, err := d.record(uploadID{peer: nodeID{7, 7, 7}}, netip.Addr{}, true, now)
	if err != nil || p.Strike.IsZero() || len(d.records) != maxSkips+maxStrikes {
		t.Fatal("strike dropped at capacity", err, len(d.records))
	}
}
