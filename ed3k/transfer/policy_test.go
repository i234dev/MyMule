package transfer

import (
	"bytes"
	"mymule/ed3k/identity"
	"mymule/ed3k/internal/checkpoint"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestProofRequiredAndPersistentPenalties(t *testing.T) {
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	f := checkpoint.File{Key: key, Network: "test", Purpose: "penalties", Path: filepath.Join(t.TempDir(), "state")}
	d, err := NewDownloader(f, false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ip := netip.MustParseAddr("2001:4860:1:2::1")
	id := uploadID{peer: key.NodeID()}
	p, err := d.record(id, ip, false, now)
	if err != nil || !p.Strike.IsZero() || d.allowed(id, now) || !d.allowed(id, now.Add(4*time.Hour)) {
		t.Fatal("unproven failure", err, p)
	}
	id.root[0]++
	p, err = d.record(id, ip, true, now)
	if err != nil || !p.BanUntil.IsZero() {
		t.Fatal("first strike", p, err)
	}
	d, err = NewDownloader(f, false)
	if err != nil {
		t.Fatal(err)
	}
	id.root[0]++
	p, err = d.record(id, ip, true, now.Add(time.Hour))
	if err != nil || !p.BanUntil.Equal(now.Add(25*time.Hour)) || p.Host.Bits() != 64 || !p.HostUntil.Equal(now.Add(2*time.Hour)) {
		t.Fatal("second strike", p, err)
	}
	id.root[0]++
	if d.allowed(id, now.Add(2*time.Hour)) {
		t.Fatal("ban did not span files")
	}
	p, err = d.record(id, ip, true, now.Add(26*time.Hour))
	if err != nil || !p.BanUntil.Equal(now.Add((26+30*24)*time.Hour)) {
		t.Fatal("repeat", p, err)
	}
}

func TestReportRechecksOnlySentData(t *testing.T) {
	data := []byte("file")
	f, err := IndexFile(bytes.NewReader(data), 4, "test")
	if err != nil {
		t.Fatal(err)
	}
	u := NewUploader(2, false)
	u.Share(f)
	now := time.Now()
	id := uploadID{root: f.Root()}
	data[1]++
	u.report(f, id, 0, nil, now)
	u.report(f, id, 0, map[uint64]time.Time{0: now.Add(-11 * time.Minute)}, now)
	if u.Info(f.Root()) == nil {
		t.Fatal("unsubstantiated report")
	}
	u.report(f, id, 0, map[uint64]time.Time{0: now}, now)
	if u.Info(f.Root()) != nil {
		t.Fatal("damaged file still shared")
	}
}
