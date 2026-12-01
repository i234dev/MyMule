package download

import (
	"os"
	"testing"
	"time"

	"mymule/internal/ed2k"
)

// slowHash makes hashing a part wait until release is closed, and closes
// hashing when it starts.
func slowHash(t *testing.T) (hashing, release chan struct{}) {
	hashing, release = make(chan struct{}), make(chan struct{})
	old := hashPart
	var started bool
	hashPart = func(f *os.File, r Range, want ed2k.Hash) bool {
		if !started {
			started = true
			close(hashing)
			<-release
		}
		return old(f, r, want)
	}
	t.Cleanup(func() { hashPart = old })
	return hashing, release
}

// writePartButLast writes the first part of data as owner, all but its
// last block, which it returns (reserved by owner, not written).
func writePartButLast(t *testing.T, pf *PartFile, data []byte, owner string) Range {
	t.Helper()
	var last Range
	for {
		bs := pf.Reserve(owner, []bool{true, false}, 3)
		if len(bs) == 0 {
			break
		}
		for _, b := range bs {
			if b.End == ed2k.PartSize {
				last = b
				continue
			}
			if _, err := pf.Write(owner, b.Start, data[b.Start:b.End]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if last.End != ed2k.PartSize {
		t.Fatal("the last block of the part was not reserved")
	}
	return last
}

// Completing a part hashes it without the download's lock: meanwhile its
// progress can be read and other parts written, and nothing is written
// into the part being hashed. The result is recorded afterwards.
func TestVerifyWithoutLock(t *testing.T) {
	dir := t.TempDir()
	data := testData(ed2k.PartSize + 5000)
	link, fh := linkFor(t, "slowverify.bin", data)
	pf, err := Create(dir, link)
	if err != nil {
		t.Fatal(err)
	}
	defer pf.Close()
	if err := pf.SetHashSet(fh.Parts); err != nil {
		t.Fatal(err)
	}
	last := writePartButLast(t, pf, data, "a")
	// The other part, reserved now so its writer has a block.
	other := pf.Reserve("b", []bool{false, true}, 1)
	if len(other) != 1 || other[0].Start < ed2k.PartSize {
		t.Fatalf("other part: %v", other)
	}

	hashing, release := slowHash(t)
	wrote := make(chan bool, 1)
	go func() {
		complete, err := pf.Write("a", last.Start, data[last.Start:last.End])
		if err != nil {
			t.Error(err)
		}
		wrote <- complete
	}()
	<-hashing

	done := make(chan struct{})
	go func() {
		defer close(done)
		pf.Progress()
		if _, err := pf.Write("b", other[0].Start, data[other[0].Start:other[0].End]); err != nil {
			t.Error(err)
		}
		// The part being hashed takes nothing more.
		if _, err := pf.Write("a", last.Start, data[last.Start:last.End]); err != ErrNotReserved {
			t.Errorf("write into the part being hashed: %v", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the download waited for a part being hashed")
	}
	if pf.VerifiedParts()[0] {
		t.Fatal("verified before it was hashed")
	}
	close(release)
	if complete := <-wrote; !complete {
		t.Fatal("not complete once both parts are in")
	}
	if pf.VerifiedCount() != 2 {
		t.Fatalf("%d parts verified", pf.VerifiedCount())
	}
}

// A download closed while a part was being hashed verifies that part when
// it is opened again: complete but unverified, nothing would download it.
func TestVerifyInterruptedByClose(t *testing.T) {
	dir := t.TempDir()
	data := testData(ed2k.PartSize + 5000)
	link, fh := linkFor(t, "closed.bin", data)
	pf, err := Create(dir, link)
	if err != nil {
		t.Fatal(err)
	}
	if err := pf.SetHashSet(fh.Parts); err != nil {
		t.Fatal(err)
	}
	last := writePartButLast(t, pf, data, "a")
	hashing, release := slowHash(t)
	wrote := make(chan struct{})
	go func() {
		defer close(wrote)
		pf.Write("a", last.Start, data[last.Start:last.End])
	}()
	<-hashing
	if err := pf.Close(); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-wrote
	if pf.VerifiedCount() != 0 {
		t.Fatal("a result recorded for a closed download")
	}
	again, err := Open(pf.metaPath)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.VerifiedCount() != 1 {
		t.Fatalf("reopened: %d parts verified, want 1", again.VerifiedCount())
	}
}
