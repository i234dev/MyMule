package download

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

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
func peerFills(t *testing.T, pf *PartFile, owner string, avail []bool, data []byte, max int) (n int) {
	t.Helper()
	for n < max {
		blocks := pf.Reserve(owner, avail, 1)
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

// fetch is what ed3k/transfer does with one source that has all of data: the
// last block first, then in order, each taken from the disk when it is right
// there. It ends after max blocks from the source.
func fetch(t *testing.T, m *Manager, h ed2k.Hash, root [32]byte, data []byte, max int) (got int, err error) {
	t.Helper()
	f := m.ED3KOpen(h, root)
	if f == nil {
		t.Fatal("not opened")
	}
	defer f.Close()
	if err := f.Complete(t.Context()); err != nil {
		return 0, err
	}
	n := (len(data) + b3Block - 1) / b3Block
	for i := range n {
		off := (i + n - 1) % n * b3Block
		want := data[off:min(off+b3Block, len(data))]
		buf := make([]byte, len(want))
		if _, err := f.ReadAt(buf, int64(off)); err == nil && bytes.Equal(buf, want) {
			continue
		}
		if _, err := f.Unchecked().ReadAt(buf, int64(off)); err != nil || !bytes.Equal(buf, want) {
			if got == max {
				return got, nil
			}
			got++
		}
		if _, err := f.WriteAt(want, int64(off)); err != nil {
			return got, err
		}
	}
	return got, f.Complete(t.Context())
}

func reopen(t *testing.T, m *Manager, h ed2k.Hash) *PartFile {
	t.Helper()
	f := m.files[h]
	if err := f.pf.Close(); err != nil {
		t.Fatal(err)
	}
	pf, err := Open(f.pf.metaPath)
	if err != nil {
		t.Fatal(err)
	}
	f.pf = pf
	t.Cleanup(func() { m.wg.Wait(); pf.Close() })
	return pf
}

func finished(t *testing.T, m *Manager, done chan string, data []byte) {
	t.Helper()
	select {
	case path := <-done:
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
			t.Fatal("finished file differs:", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("not finished")
	}
	m.wg.Wait()
	if left, _ := filepath.Glob(filepath.Join(m.cfg.TempDir, "*")); len(left) != 0 {
		t.Fatal("left behind:", left)
	}
}

func random(n int64) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// One file from both networks: what eD2K sent and is right under the root is
// used, what is wrong costs a block, and nobody waits for the other.
func TestBothNetworksFillOneFile(t *testing.T) {
	data := random(3*ed2k.PartSize + 1<<20)
	m, h, set, done := ed3kManager(t, data)
	pf := m.files[h].pf
	pf.SetHashSet(set)
	peerFills(t, pf, "peer", []bool{false, true, false, false}, data, 20)
	r := pf.Reserve("bad", []bool{false, false, true, false}, 1)[0]
	pf.Write("bad", r.Start, make([]byte, r.Len()))
	got, err := fetch(t, m, h, [32]byte{1}, data, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if all := (len(data) + b3Block - 1) / b3Block; got > all-10 {
		t.Fatalf("%d of %d blocks fetched: those of the peer were not used", got, all)
	}
	finished(t, m, done, data)
}

// Second review, A, C and E: whatever state eD2K left the parts in, one source
// with the file completes it in one go.
func TestED3KFinishesAlone(t *testing.T) {
	for name, prepare := range map[string]func(pf *PartFile, data []byte, set []ed2k.Hash){
		"nothing here":     func(pf *PartFile, _ []byte, set []ed2k.Hash) { pf.SetHashSet(set) },
		"no hash set":      func(*PartFile, []byte, []ed2k.Hash) {},
		"a peer left":      func(pf *PartFile, data []byte, _ []ed2k.Hash) { peerFills(t, pf, "p", nil, data, 1) },
		"a peer is active": func(pf *PartFile, _ []byte, set []ed2k.Hash) { pf.SetHashSet(set); pf.Reserve("p", nil, 50) },
		"isolated part": func(pf *PartFile, data []byte, set []ed2k.Hash) {
			pf.SetHashSet(set)
			pf.isolate[0] = true
			peerFills(t, pf, "p", nil, data, 1)
		},
	} {
		for _, size := range []int64{5 << 20, 4*ed2k.PartSize + 99, 2 * ed2k.PartSize} {
			t.Run(fmt.Sprint(name, " ", size), func(t *testing.T) {
				data := random(size)
				m, h, set, done := ed3kManager(t, data)
				prepare(m.files[h].pf, data, set)
				if _, err := fetch(t, m, h, [32]byte{1}, data, 1000); err != nil {
					t.Fatal(err)
				}
				finished(t, m, done, data)
			})
		}
	}
}

// Second review, A and B: neither a restart nor a source that is away costs
// what is here already.
func TestED3KDataKept(t *testing.T) {
	for _, size := range []int64{5 << 20, 4*ed2k.PartSize + 99} {
		data := random(size)
		m, h, _, done := ed3kManager(t, data)
		all := (len(data) + b3Block - 1) / b3Block
		got, err := fetch(t, m, h, [32]byte{1}, data, all/2)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 10 { // its source is away; others claim other roots
			for _, root := range [][32]byte{{1}, {byte(i + 2)}} {
				f := m.ED3KOpen(h, root)
				f.Complete(t.Context())
				f.Close()
			}
		}
		pf := reopen(t, m, h)
		if have, _ := pf.Progress(); have < int64(got-1)*b3Block {
			t.Fatal("lost: have", have, "of", got, "blocks")
		}
		if roots := pf.SideRoots(); len(roots) != 1 || roots[0] != [32]byte{1} {
			t.Fatal(roots)
		}
		more, err := fetch(t, m, h, [32]byte{1}, data, 1000)
		if err != nil || got+more != all {
			t.Fatalf("%v: %d and %d blocks of %d", err, got, more, all)
		}
		finished(t, m, done, data)
	}
}

// Bytes damaged on the disk while MyMule was stopped are got again, and the
// root is not blamed for them.
func TestED3KDataDamaged(t *testing.T) {
	data := random(ed2k.PartSize + 1<<20)
	m, h, _, done := ed3kManager(t, data)
	root := [32]byte{1}
	fetch(t, m, h, root, data, 39)
	pf := m.files[h].pf
	path := pf.sidePath(pf.sides[0], 0)
	pf = reopen(t, m, h)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[5]++
	os.WriteFile(path, b, 0o600)
	for range 3 {
		if _, err = fetch(t, m, h, root, data, 1000); pf.BadRoot(root) {
			t.Fatal("the root was blamed:", err)
		}
		if pf.Complete() {
			finished(t, m, done, data)
			return
		}
	}
	t.Fatal(err)
}

// Second review, D: bad data from eD2K peers never costs a true root.
func TestBadPeersDoNotCostRoot(t *testing.T) {
	data := random(5*ed2k.PartSize + 5)
	m, h, set, done := ed3kManager(t, data)
	pf := m.files[h].pf
	pf.SetHashSet(set)
	root := [32]byte{1}
	fetch(t, m, h, root, data, 60)
	for p := 2; p < 5; p++ {
		avail := make([]bool, 6)
		avail[p] = true
		peerFills(t, pf, fmt.Sprint("bad", p), avail, make([]byte, len(data)), 1000)
	}
	if pf.Corrupt() == 0 || pf.BadRoot(root) {
		t.Fatal(pf.Corrupt(), pf.BadRoot(root))
	}
	if _, err := fetch(t, m, h, root, data, 1000); err != nil {
		t.Fatal(err)
	}
	finished(t, m, done, data)
}

// First review, 3: whoever claims a false root and brings a block now and then
// costs what eD2K brings nothing.
func TestFalseRootCannotStall(t *testing.T) {
	data := random(2*ed2k.PartSize + 5)
	other := random(int64(len(data)))
	m, h, set, _ := ed3kManager(t, data)
	pf := m.files[h].pf
	pf.SetHashSet(set)
	perPart := int((ed2k.PartSize + peer.BlockSize - 1) / peer.BlockSize)
	sent := 0
	for i := 0; !pf.Complete(); i++ {
		if f := m.ED3KOpen(h, [32]byte{9}); f != nil {
			off := i % (len(data) / b3Block) * b3Block
			f.WriteAt(other[off:off+b3Block], int64(off))
			f.Close()
		}
		n := peerFills(t, pf, "honest", nil, data, 7)
		if n == 0 {
			t.Fatal("nothing left for the honest peer")
		}
		sent += n
	}
	if sent != 2*perPart+1 {
		t.Fatalf("the honest peer sent %d blocks for a file of %d", sent, 2*perPart+1)
	}
}

// First review, 4, and second, F: a late hash set is checked without
// holding up the status, and settles what ed3k brought before.
func TestLateHashSet(t *testing.T) {
	data := random(2*ed2k.PartSize + 5)
	m, h, set, done := ed3kManager(t, data)
	pf := m.files[h].pf
	peerFills(t, pf, "p", []bool{true, false, false}, data, 1000)
	f := m.ED3KOpen(h, [32]byte{1})
	if err := putBlocks(t, f, data, int(ed2k.PartSize)/b3Block*b3Block, len(data)); err != nil {
		t.Fatal(err)
	}
	old := hashPart
	hashing, release := make(chan bool, 8), make(chan bool)
	hashPart = func(f *os.File, r Range, want ed2k.Hash) bool { hashing <- true; <-release; return old(f, r, want) }
	defer func() { hashPart = old }()
	ended := make(chan error, 1)
	go func() { ended <- pf.SetHashSet(set) }()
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
	m.hashSetCame(h)
	finished(t, m, done, data)
}

// Cancelling a download leaves nothing, nor does one whose state file is gone.
func TestED3KDataRemoved(t *testing.T) {
	data := random(5 << 20)
	m, h, _, _ := ed3kManager(t, data)
	fetch(t, m, h, [32]byte{1}, data, 5)
	pf := m.files[h].pf
	dir := pf.sidesDir()
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
	pf.Delete()
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	mine := filepath.Join(m.cfg.TempDir, "my files.ed3k")
	os.MkdirAll(filepath.Join(dir, "x"), 0o755)
	os.Mkdir(mine, 0o755)
	LoadAll(m.cfg.TempDir)
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := os.Stat(mine); err != nil {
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

// A root from a link is kept over a restart, as is one found false; a mere
// claim is not.
func TestRootKept(t *testing.T) {
	data := random(ed2k.PartSize + 5)
	m := NewManager(Config{TempDir: t.TempDir(), IncomingDir: t.TempDir()})
	h, set := ed2kOf(data)
	if err := m.AddLink(ed2k.Link{Name: "f.bin", Size: int64(len(data)), Hash: h, Root: [32]byte{3}}); err != nil {
		t.Fatal(err)
	}
	m.files[h].pf.SetHashSet(set)
	m.ED3KOpen(h, [32]byte{1}).Close()
	if _, err := fetch(t, m, h, [32]byte{4}, random(int64(len(data))), 1000); !errors.Is(err, ErrPairFalse) {
		t.Fatal(err)
	}
	reopen(t, m, h)
	if w := m.ED3KWants(); len(w) != 1 || len(w[0].Roots) != 1 || w[0].Roots[0] != [32]byte{3} {
		t.Fatal(w)
	}
	if m.ED3KOpen(h, [32]byte{4}) != nil {
		t.Fatal("a false root is taken again after a restart")
	}
}

// Third review, 3: killed at any moment, MyMule loses nothing of the parts
// that just went into the download.
func TestED3KSurvivesKill(t *testing.T) {
	data := random(3*ed2k.PartSize + 5)
	m, h, set, done := ed3kManager(t, data)
	fetch(t, m, h, [32]byte{1}, data, 80)
	pf := m.files[h].pf
	if err := pf.Save(); err != nil {
		t.Fatal(err)
	}
	before, _ := pf.Progress()
	state, _ := os.ReadFile(pf.metaPath)
	pf.SetHashSet(set)
	if pf.settleSides(func() bool { return false }); !pf.verified[0] || !pf.verified[1] {
		t.Fatal("nothing settled")
	}
	pf.mu.Lock()
	pf.dirty = false // killed: neither saved nor tidied
	pf.mu.Unlock()
	pf.Close()
	os.WriteFile(pf.metaPath, state, 0o600)
	pf = reopen(t, m, h)
	if now, _ := pf.Progress(); now < before {
		t.Fatalf("lost: %d of %d bytes left", now, before)
	}
	pf.SetHashSet(set)
	pf.settleSides(func() bool { return false })
	if err := pf.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pf.sidePath(pf.sides[0], 0)); !errors.Is(err, os.ErrNotExist) || !pf.sides[0].good {
		t.Fatal("the part stays beside the download:", err)
	}
	if _, err := fetch(t, m, h, [32]byte{1}, data, 1000); err != nil {
		t.Fatal(err)
	}
	finished(t, m, done, data)
}

// Third review, 2: a false root that never makes a part whole is found out by
// a part eD2K verified, and cannot take much disk before.
func TestFalseRootsDisk(t *testing.T) {
	data := random(2*ed2k.PartSize + 5)
	m, h, set, _ := ed3kManager(t, data)
	pf := m.files[h].pf
	pf.SetHashSet(set)
	f := m.ED3KOpen(h, [32]byte{9})
	if err := putBlocks(t, f, random(int64(len(data))), 0, 30*b3Block); err != nil {
		t.Fatal(err)
	}
	f.Close()
	peerFills(t, pf, "p", []bool{true, false, false}, data, 1000)
	if err := pf.Save(); err != nil {
		t.Fatal(err)
	}
	if !pf.BadRoot([32]byte{9}) || len(pf.sides) != 0 {
		t.Fatal("still trusted")
	}
	f = m.ED3KOpen(h, [32]byte{8})
	putBlocks(t, f, random(int64(len(data))), int(ed2k.PartSize)/b3Block*b3Block+b3Block, len(data)-3*b3Block)
	pf.freeSides()
	if len(pf.sides) != 1 || len(pf.sides[0].have) != 0 {
		t.Fatal("kept on a full disk")
	}
	f.Close()
}

func bigFile(t *testing.T, parts int64) (*PartFile, *side, []ed2k.Hash) {
	t.Helper()
	zero := make([]byte, ed2k.PartSize)
	var set []ed2k.Hash
	var all []byte
	h := hashOf(zero)
	for range parts {
		set = append(set, h)
		all = append(all, h[:]...)
	}
	h = hashOf(nil)
	set = append(set, h)
	hash := hashOf(append(all, h[:]...))
	pf, err := create(t.TempDir(), ed2k.Link{Name: "f", Size: parts * ed2k.PartSize, Hash: hash}, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pf.Close() })
	return pf, pf.openSide([32]byte{1}), set
}

// Fourth review, 1: a hash set that comes late costs nothing of what is whole
// and waits to be checked, with blocks still coming and a full disk.
func TestLateHashSetKeepsData(t *testing.T) {
	pf, s, set := bigFile(t, 20)
	block := make([]byte, b3Block)
	const have = 16 * ed2k.PartSize / b3Block * b3Block // more than maxPartial
	for off := int64(0); off < have; off += b3Block {
		if _, err := pf.writeSide(s, block, off); err != nil {
			t.Fatal(err)
		}
	}
	if err := pf.SetHashSet(set); err != nil {
		t.Fatal(err)
	}
	for off := int64(have); off < have+20*b3Block; off += b3Block {
		if _, err := pf.writeSide(s, block, off); err != nil {
			t.Fatal(err)
		}
	}
	pf.freeSides()
	if now, _ := pf.Progress(); now < 15*ed2k.PartSize {
		t.Fatalf("%d of %d bytes left", now, int64(have))
	}
	pf.settleSides(func() bool { return false })
	for p := range 15 {
		if !pf.verified[p] {
			t.Fatal("part", p, "not taken")
		}
	}
}

// Second to fourth review: parts that never get whole have a limit, proven
// root or not; at it nothing is dropped to be fetched again, and a source with
// all of the file still completes it.
func TestPartialLimit(t *testing.T) {
	for _, good := range []bool{false, true} {
		pf, s, set := bigFile(t, 24)
		pf.SetHashSet(set)
		s.good = good
		block := make([]byte, b3Block)
		var err error
		for off := int64(6 * ed2k.PartSize / b3Block * b3Block); off+b3Block <= pf.Size; off += b3Block {
			if off%ed2k.PartSize < b3Block {
				continue // no part gets whole
			}
			if _, err = pf.writeSide(s, block, off); err != nil {
				break
			}
		}
		had := s.have.Total()
		if !errors.Is(err, errManyPartial) || had < maxPartial || had > maxPartial+2*ed2k.PartSize {
			t.Fatal(err, had)
		}
		n := pf.Size / b3Block
		for i := range n + 1 {
			off := (i + n) % (n + 1) * b3Block
			if off >= pf.Size {
				continue
			}
			if _, err := pf.writeSide(s, block[:min(b3Block, pf.Size-off)], off); err != nil {
				t.Fatal(off/ed2k.PartSize, err)
			}
		}
		if !pf.Complete() {
			t.Fatal("not complete")
		}
		pf.Close()
	}
}

// Third review, 5: a verified part damaged while MyMule was stopped is got
// again, and costs no root.
func TestDamagedPartKeepsRoot(t *testing.T) {
	data := random(ed2k.PartSize + 1<<20)
	m, h, set, done := ed3kManager(t, data)
	pf := m.files[h].pf
	pf.SetHashSet(set)
	peerFills(t, pf, "p", []bool{true, false}, data, 1000)
	pf.Close()
	b, _ := os.ReadFile(pf.dataPath)
	b[7]++
	os.WriteFile(pf.dataPath, b, 0o600)
	pf = reopen(t, m, h)
	for i := 0; i < 2 && !pf.Complete(); i++ { // complete, it is being finished
		if _, err := fetch(t, m, h, [32]byte{1}, data, 1000); err != nil {
			t.Fatal(err)
		}
	}
	if pf.BadRoot([32]byte{1}) {
		t.Fatal("the root was blamed")
	}
	finished(t, m, done, data)
}

// Third review, 6: only data makes room among the roots, not a mere claim.
func TestClaimCostsNoData(t *testing.T) {
	data := random(5 << 20)
	m, h, _, _ := ed3kManager(t, data)
	pf := m.files[h].pf
	for i := range maxSides {
		f := m.ED3KOpen(h, [32]byte{byte(i + 1)})
		putBlocks(t, f, data, 0, (i+1)*b3Block)
		f.Close()
	}
	f := m.ED3KOpen(h, [32]byte{99})
	if len(pf.SideRoots()) != maxSides+1 {
		t.Fatal(pf.SideRoots())
	}
	putBlocks(t, f, data, 0, b3Block)
	f.Close()
	if roots := pf.SideRoots(); len(roots) != maxSides || roots[0] != [32]byte{maxSides} {
		t.Fatal(roots)
	}
}

// Second review, F: a try cancelled while the hash set comes leaves nothing
// that later checks do not finish.
func TestCompleteCancelled(t *testing.T) {
	data := random(3*ed2k.PartSize + 5)
	m, h, set, done := ed3kManager(t, data)
	pf := m.files[h].pf
	f := m.ED3KOpen(h, [32]byte{1})
	if err := putBlocks(t, f, data, 0, len(data)); err != nil {
		t.Fatal(err)
	}
	ctx := &cancelledLater{Context: t.Context(), at: func() { pf.SetHashSet(set) }}
	if err := f.Complete(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	f.Close()
	if got, err := fetch(t, m, h, [32]byte{1}, data, 1000); err != nil || got != 0 {
		t.Fatal(got, err)
	}
	finished(t, m, done, data)
}

type cancelledLater struct {
	context.Context
	n  int
	at func()
}

func (c *cancelledLater) Err() error {
	if c.n++; c.n < 3 {
		return nil
	}
	if c.n == 3 {
		c.at()
	}
	return context.Canceled
}
