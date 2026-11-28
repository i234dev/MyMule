package download

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// A slow flush (a big file on a slow disk) does not hold the download up:
// its progress can be read and peers can write meanwhile. The state saved
// is the one from before the flush, and what was written during it is
// saved next time.
func TestSaveFlushesWithoutLock(t *testing.T) {
	dir := t.TempDir()
	data := testData(5000)
	link, _ := linkFor(t, "slowdisk.bin", data)
	pf, err := Create(dir, link)
	if err != nil {
		t.Fatal(err)
	}
	defer pf.Close()
	blocks := pf.Reserve("peer", nil, 100)
	if len(blocks) < 1 {
		t.Fatal("no blocks")
	}
	// Write all but the last few bytes of the first block.
	first := blocks[0]
	cut := first.Start + (first.End-first.Start)/2
	if _, err := pf.Write("peer", first.Start, data[first.Start:cut]); err != nil {
		t.Fatal(err)
	}

	flushing, release := make(chan struct{}), make(chan struct{})
	old := syncData
	syncData = func(f *os.File) error { close(flushing); <-release; return old(f) }
	defer func() { syncData = old }()

	saved := make(chan error, 1)
	go func() { saved <- pf.Save() }()
	<-flushing

	got := make(chan int64, 1)
	go func() {
		done, _ := pf.Progress()
		if _, err := pf.Write("peer", cut, data[cut:first.End]); err != nil {
			t.Error(err)
		}
		got <- done
	}()
	select {
	case done := <-got:
		if done != cut-first.Start {
			t.Fatalf("progress %d, want %d", done, cut-first.Start)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reading the progress waited for the flush")
	}

	close(release)
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	syncData = old
	if m := readMeta(t, pf.metaPath); doneBytes(m) != cut-first.Start {
		t.Fatalf("state says %d bytes, want the %d flushed", doneBytes(m), cut-first.Start)
	}
	if err := pf.Save(); err != nil {
		t.Fatal(err)
	}
	if m := readMeta(t, pf.metaPath); doneBytes(m) != first.End-first.Start {
		t.Fatalf("second save: state says %d bytes, want %d", doneBytes(m), first.End-first.Start)
	}
}

// A download cancelled while its data is being flushed does not get its
// state file back.
func TestSaveDeletedDuringFlush(t *testing.T) {
	dir := t.TempDir()
	data := testData(5000)
	link, _ := linkFor(t, "cancelled.bin", data)
	pf, err := Create(dir, link)
	if err != nil {
		t.Fatal(err)
	}
	b := pf.Reserve("peer", nil, 1)[0]
	if _, err := pf.Write("peer", b.Start, data[b.Start:b.End]); err != nil {
		t.Fatal(err)
	}
	flushing, release := make(chan struct{}), make(chan struct{})
	old := syncData
	syncData = func(f *os.File) error { close(flushing); <-release; return old(f) }
	defer func() { syncData = old }()
	saved := make(chan error, 1)
	go func() { saved <- pf.Save() }()
	<-flushing
	if err := pf.Delete(); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pf.metaPath); !os.IsNotExist(err) {
		t.Fatal("the state of a cancelled download was written again")
	}
}

// A save that flushed without the lock does not write its older state over
// one saved meanwhile (Finish saving where the file is going).
func TestSaveDoesNotOverwriteNewer(t *testing.T) {
	dir := t.TempDir()
	data := testData(5000)
	link, _ := linkFor(t, "newer.bin", data)
	pf, err := Create(dir, link)
	if err != nil {
		t.Fatal(err)
	}
	defer pf.Close()
	b := pf.Reserve("peer", nil, 1)[0]
	if _, err := pf.Write("peer", b.Start, data[b.Start:b.End]); err != nil {
		t.Fatal(err)
	}
	flushing, release := make(chan struct{}), make(chan struct{})
	old := syncData
	var once bool
	syncData = func(f *os.File) error {
		if !once {
			once = true
			close(flushing)
			<-release
		}
		return old(f)
	}
	defer func() { syncData = old }()
	saved := make(chan error, 1)
	go func() { saved <- pf.Save() }()
	<-flushing
	pf.mu.Lock()
	pf.finishing = "/somewhere/newer.bin"
	err = pf.saveLocked()
	pf.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	if m := readMeta(t, pf.metaPath); m.Finishing != "/somewhere/newer.bin" {
		t.Fatalf("an older state was written over the newer one (finishing %q)", m.Finishing)
	}
}

func readMeta(t *testing.T, path string) partMeta {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m partMeta
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func doneBytes(m partMeta) int64 {
	var n int64
	for _, r := range m.Done {
		n += r[1] - r[0]
	}
	return n
}
