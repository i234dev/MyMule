package download

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"testing"

	"mymule/internal/ed2k"
	"mymule/internal/md4"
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

// One file from both networks: an eD2K peer's block is replaced where ed3k
// data was checked, and what the peer sends there later is not written.
func TestBothNetworksFillOneFile(t *testing.T) {
	data := make([]byte, ed2k.PartSize+1<<20)
	rand.Read(data)
	m, h, set, done := ed3kManager(t, data)
	pf := m.files[h].pf
	if err := pf.SetHashSet(set); err != nil {
		t.Fatal(err)
	}
	blocks := pf.Reserve("peer", nil, 3)
	bad := bytes.Repeat([]byte{0xAA}, 10000)
	first := blocks[0]
	if _, err := pf.Write("peer", first.Start, bad); err != nil {
		t.Fatal(err)
	}
	f := m.ED3KOpen(h, [32]byte{1})
	if f == nil {
		t.Fatal("not opened")
	}
	// ed3k covers only the beginning of the peer's block: the rest stays
	// the peer's, the checked bytes do not.
	at := first.Start / b3Block * b3Block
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

// Without an eD2K peer the hash set is made from the data, and checked.
func TestHashSetFromData(t *testing.T) {
	data := make([]byte, 2*ed2k.PartSize) // an exact multiple: an empty last part hash
	rand.Read(data)
	m, h, _, done := ed3kManager(t, data)
	f := m.ED3KOpen(h, [32]byte{1})
	if err := putBlocks(t, f, data, 0, len(data)); err != nil {
		t.Fatal(err)
	}
	if err := f.Complete(); err != nil {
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
		if err := f.Complete(); !errors.Is(err, ErrPairFalse) {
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
		if err := putBlocks(t, f, other, 0, b3Block); !errors.Is(err, ErrPairFalse) {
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
	if root, _ := again.Root(); root != [32]byte{2} {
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
