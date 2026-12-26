package ed3knet

import (
	"context"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"mymule/internal/download"
	"mymule/internal/ed2k"
)

// lockedDownloads stands for the download manager: everything it is asked
// takes its lock, which it holds itself while it asks PreferED3K.
type lockedDownloads struct {
	mu    sync.Mutex
	wants []download.ED3KWant
}

func (d *lockedDownloads) ED3KWants() []download.ED3KWant {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.wants
}

func (d *lockedDownloads) ED3KOpen(ed2k.Hash, [32]byte) *download.ED3KFile {
	d.mu.Lock()
	defer d.mu.Unlock()
	return nil
}

func (d *lockedDownloads) ED3KRunning(ed2k.Hash) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return true
}

func (d *lockedDownloads) ED3KBadRoot(ed2k.Hash, [32]byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return false
}

// Review of the integration, 1: the manager asks PreferED3K with its lock
// held, so the engine must not ask the manager with its own held.
func TestNoLockInversion(t *testing.T) {
	old := wantsEvery
	wantsEvery = 50 * time.Microsecond
	t.Cleanup(func() { wantsEvery = old })
	key, err := LoadKey(filepath.Join(t.TempDir(), "ed3k.key"))
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	dl := &lockedDownloads{}
	e, err := New(Config{Dir: t.TempDir(), Key: key, Conn: pc, Downloads: func() Downloads { return dl }})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for i := range 50 {
		h := ed2k.Hash{byte(i + 1)}
		dl.wants = append(dl.wants, download.ED3KWant{Hash: h, Roots: [][32]byte{{1}}, Size: 10})
		e.jobs[h] = &job{running: true, cancel: func() {}}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan struct{})
	go func() { defer close(ended); e.runDownloads(ctx) }()
	asked := make(chan struct{})
	go func() {
		defer close(asked)
		// Long enough for the two to meet, whatever the timer's grain.
		for i, end := 0, time.Now().Add(2*time.Second); time.Now().Before(end); i++ {
			dl.mu.Lock()
			e.PreferED3K(ed2k.Hash{1}, ed2k.Hash{byte(i%50 + 1)})
			dl.mu.Unlock()
		}
	}()
	for _, c := range []chan struct{}{asked, ended} {
		select {
		case <-c:
		case <-time.After(20 * time.Second):
			t.Fatal("deadlock")
		}
		cancel()
	}
}
