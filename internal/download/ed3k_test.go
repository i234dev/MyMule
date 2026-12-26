package download

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	"mymule/ed3k/transfer"

	"mymule/internal/ed2k"
	"mymule/internal/md4"
	"mymule/internal/peer"
)

func hashOf(b []byte) (h ed2k.Hash) {
	m := md4.New()
	m.Write(b)
	copy(h[:], m.Sum(nil))
	return h
}

func ed2kOf(data []byte) (root ed2k.Hash, set []ed2k.Hash) {
	if int64(len(data)) < ed2k.PartSize {
		return hashOf(data), nil
	}
	var all []byte
	for off := 0; off <= len(data); off += int(ed2k.PartSize) {
		h := hashOf(data[off:min(len(data), off+int(ed2k.PartSize))])
		set = append(set, h)
		all = append(all, h[:]...)
	}
	return hashOf(all), set
}

func ed3kManager(t *testing.T, data []byte) (*Manager, ed2k.Hash, []ed2k.Hash, chan string) {
	t.Helper()
	done := make(chan string, 1)
	m := NewManager(Config{TempDir: t.TempDir(), IncomingDir: t.TempDir(), OnComplete: func(_ ed2k.Hash, _, path string) { done <- path }})
	h, set := ed2kOf(data)
	if err := m.AddLink(ed2k.Link{Name: "f.bin", Size: int64(len(data)), Hash: h}); err != nil {
		t.Fatal(err)
	}
	pf := m.files[h].pf
	t.Cleanup(func() { m.wg.Wait(); pf.Close() }) // Windows removes no open file
	return m, h, set, done
}

const b3Block = 256 << 10

func putBlocks(t *testing.T, f *ED3KFile, data []byte, from, to int) error {
	t.Helper()
	for off := from; off < to; off += b3Block {
		if _, err := f.WriteAt(data[off:min(off+b3Block, len(data))], int64(off)); err != nil {
			return err
		}
	}
	return nil
}

// peerFills downloads what Reserve gives a peer of data, up to max blocks.
func peerFills(t *testing.T, pf *PartFile, owner string, data []byte, max int) (n int) {
	t.Helper()
	for n < max {
		blocks := pf.Reserve(owner, nil, 1)
		if len(blocks) == 0 {
			return n
		}
		if _, err := pf.Write(owner, blocks[0].Start, data[blocks[0].Start:blocks[0].End]); err != nil {
			t.Fatal(err)
		}
		n++
	}
	return n
}

// One file from both networks: once the root is proven, ed3k fills in where
// an eD2K peer is, whose unchecked bytes there are replaced for good.
func TestBothNetworksFillOneFile(t *testing.T) {
	data := make([]byte, 3*ed2k.PartSize+1<<20)
	rand.Read(data)
	m, h, set, done := ed3kManager(t, data)
	pf := m.files[h].pf
	if err := pf.SetHashSet(set); err != nil {
		t.Fatal(err)
	}
	blocks := pf.Reserve("peer", []bool{false, true, false, false}, 3)
	first := blocks[0]
	bad := bytes.Repeat([]byte{0xAA}, 10000)
	if _, err := pf.Write("peer", first.Start, bad); err != nil {
		t.Fatal(err)
	}
	f := m.ED3KOpen(h, [32]byte{1})
	at := first.Start / b3Block * b3Block
	if f.Wants(at, b3Block) {
		t.Fatal("an unproven root may write into the peer's part")
	}
	if _, err := f.WriteAt(data[at:at+b3Block], at); !errors.Is(err, transfer.ErrUnwanted) {
		t.Fatal(err)
	}
	// A part of its own proves it.
	part := int(ed2k.PartSize) / b3Block * b3Block
	if err := putBlocks(t, f, data, 0, part); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(data[part:ed2k.PartSize], int64(part)); err != nil {
		t.Fatal(err)
	}
	if !f.Wants(at, b3Block) {
		t.Fatal("a proven root is not used")
	}
	if _, err := f.WriteAt(data[at:at+b3Block], at); err != nil {
		t.Fatal(err)
	}
	pf.mu.Lock()
	pf.reserved[first.Start] = "peer"
	pf.mu.Unlock()
	pf.Write("peer", first.Start, bad)
	got := make([]byte, 10000)
	if _, err := f.ReadAt(got, first.Start); err != nil || !bytes.Equal(got, data[first.Start:first.Start+10000]) {
		t.Fatal("checked data overwritten:", err)
	}
	if err := putBlocks(t, f, data, 0, len(data)); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(<-done); err != nil || !bytes.Equal(got, data) {
		t.Fatal("finished file differs:", err)
	}
}

// Review of the integration, 3: whoever claims a false root and brings a
// block now and then cannot hold up what eD2K brings.
func TestFalseRootCannotStall(t *testing.T) {
	data := make([]byte, 2*ed2k.PartSize+5)
	rand.Read(data)
	other := make([]byte, len(data))
	rand.Read(other)
	m, h, set, done := ed3kManager(t, data)
	pf := m.files[h].pf
	pf.SetHashSet(set)
	perPart := int((ed2k.PartSize + peer.BlockSize - 1) / peer.BlockSize)
	sent := 0
	for try := 0; !pf.Complete() && try < 200; try++ {
		if f := m.ED3KOpen(h, [32]byte{9}); f != nil {
			for off := int64(0); off < int64(len(data)); off += b3Block {
				if end := min(off+b3Block, int64(len(data))); f.Wants(off, int(end-off)) && !pf.Has(Range{off, end}) {
					f.WriteAt(other[off:end], off)
					break
				}
			}
			f.Close()
		}
		n := peerFills(t, pf, "honest", data, perPart/4)
		if sent += n; n == 0 { // nothing for the peer: time passes
			pf.mu.Lock()
			for _, hold := range pf.b3Hold {
				hold.last = hold.last.Add(-time.Minute)
				hold.since = hold.since.Add(-time.Minute)
			}
			pf.mu.Unlock()
		}
	}
	if !pf.Complete() {
		t.Fatal("the download never ends")
	}
	if sent > 2*(2*perPart+1) {
		t.Fatalf("the honest peer sent %d blocks for a file of %d", sent, 2*perPart+1)
	}
	if pf.Banned("honest") || len(pf.strikes) != 0 {
		t.Fatal("the honest peer was blamed")
	}
	path, err := pf.Finish(m.cfg.IncomingDir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, data) {
		t.Fatal("wrong file")
	}
	_ = done
}

// A part eD2K verified, read under the root, proves it.
func TestVerifiedPartProvesRoot(t *testing.T) {
	data := make([]byte, 2*ed2k.PartSize+5)
	rand.Read(data)
	m, h, set, _ := ed3kManager(t, data)
	pf := m.files[h].pf
	pf.SetHashSet(set)
	for {
		blocks := pf.Reserve("peer", []bool{true, false, false}, 60)
		if len(blocks) == 0 {
			break
		}
		for _, b := range blocks {
			pf.Write("peer", b.Start, data[b.Start:b.End])
		}
	}
	f := m.ED3KOpen(h, [32]byte{1})
	if pf.proven {
		t.Fatal("proven by nothing")
	}
	f.Checked(b3Block, b3Block)
	if !pf.proven {
		t.Fatal("not proven")
	}
}

// Review of the integration, 4: hashing the parts of a late hash set does not
// hold up the status.
func TestLateHashSetDoesNotBlock(t *testing.T) {
	data := make([]byte, 2*ed2k.PartSize+5)
	rand.Read(data)
	m, h, set, _ := ed3kManager(t, data)
	f := m.ED3KOpen(h, [32]byte{1})
	if err := putBlocks(t, f, data, 0, len(data)-b3Block); err != nil {
		t.Fatal(err)
	}
	old := hashPart
	hashing, release := make(chan bool, 8), make(chan bool)
	hashPart = func(f *os.File, r Range, want ed2k.Hash) bool { hashing <- true; <-release; return old(f, r, want) }
	defer func() { hashPart = old }()
	ended := make(chan error, 1)
	go func() { ended <- m.files[h].pf.SetHashSet(set) }()
	<-hashing
	status := make(chan bool)
	go func() { m.Status(); close(status) }()
	select {
	case <-status:
	case <-time.After(5 * time.Second):
		t.Fatal("the status waits for the hashing")
	}
	close(release)
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
}

// Without an eD2K peer the hash set is made from the data, and checked.
func TestHashSetFromData(t *testing.T) {
	data := make([]byte, 2*ed2k.PartSize) // an exact multiple: an empty last part hash
	rand.Read(data)
	m, h, _, done := ed3kManager(t, data)
	f := m.ED3KOpen(h, [32]byte{1})
	if err := putBlocks(t, f, data, 0, len(data)); err != nil {
		t.Fatal(err)
	}
	if err := f.Complete(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(<-done); err != nil || !bytes.Equal(got, data) {
		t.Fatal("finished file differs:", err)
	}
}

// A root that names another file is found out, dropped with its data, and
// not taken again; what eD2K verified stays, and no peer is blamed.
func TestFalsePair(t *testing.T) {
	data := make([]byte, ed2k.PartSize+1<<20)
	rand.Read(data)
	other := make([]byte, len(data))
	rand.Read(other)
	root := [32]byte{9}

	t.Run("part fails", func(t *testing.T) {
		m, h, set, _ := ed3kManager(t, data)
		pf := m.files[h].pf
		pf.SetHashSet(set)
		f := m.ED3KOpen(h, root)
		if err := putBlocks(t, f, other, 0, len(other)); !errors.Is(err, ErrPairFalse) {
			t.Fatal(err)
		}
		if done, _ := pf.Progress(); done != 0 {
			t.Fatal("kept", done, "bytes of another file")
		}
		if m.ED3KOpen(h, root) != nil {
			t.Fatal("false root taken again")
		}
		if m.ED3KOpen(h, [32]byte{8}) == nil {
			t.Fatal("no other root taken")
		}
		if len(pf.isolate)+len(pf.strikes) != 0 {
			t.Fatal("somebody was blamed")
		}
	})
	t.Run("no hash set", func(t *testing.T) {
		m, h, _, _ := ed3kManager(t, data)
		f := m.ED3KOpen(h, root)
		if err := putBlocks(t, f, other, 0, len(other)); err != nil {
			t.Fatal(err)
		}
		if err := f.Complete(t.Context()); !errors.Is(err, ErrPairFalse) {
			t.Fatal(err)
		}
		if done, _ := m.files[h].pf.Progress(); done != 0 {
			t.Fatal("kept", done)
		}
	})
	t.Run("against a verified part", func(t *testing.T) {
		m, h, set, _ := ed3kManager(t, data)
		pf := m.files[h].pf
		pf.SetHashSet(set)
		for {
			blocks := pf.Reserve("peer", []bool{true, false}, 50)
			if len(blocks) == 0 {
				break
			}
			for _, r := range blocks {
				if _, err := pf.Write("peer", r.Start, data[r.Start:r.End]); err != nil {
					t.Fatal(err)
				}
			}
		}
		f := m.ED3KOpen(h, root)
		if err := putBlocks(t, f, other, 0, b3Block); !errors.Is(err, ErrPairFalse) || !f.Bad() {
			t.Fatal(err)
		}
		if done, _ := pf.Progress(); done != ed2k.PartSize {
			t.Fatal("the verified part is gone:", done)
		}
	})
}

// A claimed root nothing came for makes room for another; one from a link,
// or with data, is kept over a restart.
func TestRootKept(t *testing.T) {
	data := make([]byte, 1<<20)
	rand.Read(data)
	m, h, _, _ := ed3kManager(t, data)
	pf := m.files[h].pf
	m.ED3KOpen(h, [32]byte{1}).Close()
	if _, known := pf.Root(); known {
		t.Fatal("a mere claim stays")
	}
	f := m.ED3KOpen(h, [32]byte{2})
	f.WriteAt(data[:b3Block], 0)
	for range maxIdleRoot {
		f.Close()
		if root, _ := pf.Root(); root != [32]byte{2} {
			t.Fatal("given up too soon")
		}
	}
	f.Close() // nothing more came of it
	if done, _ := pf.Progress(); done != 0 {
		t.Fatal("an abandoned root left data")
	}
	f = m.ED3KOpen(h, [32]byte{3})
	if err := putBlocks(t, f, data, 0, len(data)-b3Block); err != nil {
		t.Fatal(err)
	}
	pf.mu.Lock()
	pf.proveRootLocked()
	pf.mu.Unlock()
	f.Close()
	if err := pf.Save(); err != nil {
		t.Fatal(err)
	}
	pf.Close()
	again, err := Open(pf.metaPath)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if root, _ := again.Root(); root != [32]byte{3} {
		t.Fatal("root lost:", root)
	}
}

func TestNextGap(t *testing.T) {
	var s RangeSet
	s.Add(Range{10, 20})
	s.Add(Range{30, 40})
	for _, c := range [][4]int64{{0, 50, 0, 10}, {10, 50, 20, 30}, {12, 18, 18, 18}, {30, 50, 40, 50}, {40, 50, 40, 50}, {20, 25, 20, 25}} {
		if got := s.nextGap(Range{c[0], c[1]}); got != (Range{c[2], c[3]}) {
			t.Errorf("%v: %v", c, got)
		}
	}
}
