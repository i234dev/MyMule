package download

import (
	"net"
	"testing"
	"time"

	"mymule/internal/ed2k"
	"mymule/internal/peer"
)

// When the temporary folder's disk is nearly full, downloads stop (no
// source is taken, said once), and go on by themselves once there is room
// again; in between they stay as they are.
func TestDiskNearlyFull(t *testing.T) {
	free := uint64(10 << 30)
	old := diskFree
	diskFree = func(string) (uint64, bool) { return free, true }
	t.Cleanup(func() { diskFree = old })

	var told []bool
	m := NewManager(Config{TempDir: t.TempDir(), Log: func(string, ...any) {}, Debug: func(string, ...any) {},
		OnDiskLow: func(low bool, _ uint64) { told = append(told, low) }})
	f := kadFile(m, 1)
	src := &Source{key: "11.1.1.1:4662", IP: net.IPv4(11, 1, 1, 1), Port: 4662, file: f, State: StateQueued,
		UserHash: ed2k.Hash{7}}
	f.sources[src.key] = src
	hello := peer.Hello{UserHash: ed2k.Hash{7}, Port: 4662}
	check := func(gb float64) {
		free = uint64(gb * (1 << 30))
		m.diskChecked = time.Time{}
		m.checkDisk()
	}

	check(10)
	if low, _ := m.DiskLow(); low || len(told) != 0 {
		t.Fatal("stopped with room")
	}
	check(0.3)
	if low, n := m.DiskLow(); !low || n != free || len(told) != 1 || !told[0] {
		t.Fatalf("not stopped: low %v, told %v", low, told)
	}
	if got := m.claimSource(hello, net.IPv4(11, 1, 1, 1)); got != nil {
		t.Fatal("a source taken with the disk nearly full")
	}
	check(0.8) // between the two: stays stopped, nothing said
	if low, _ := m.DiskLow(); !low || len(told) != 1 {
		t.Fatalf("in between: low %v, told %v", low, told)
	}
	check(2)
	if low, _ := m.DiskLow(); low || len(told) != 2 || told[1] {
		t.Fatalf("not resumed: low %v, told %v", low, told)
	}
	if got := m.claimSource(hello, net.IPv4(11, 1, 1, 1)); got != src {
		t.Fatal("the source not taken once there is room")
	}
}
