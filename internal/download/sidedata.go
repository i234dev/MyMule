package download

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"mymule/internal/ed2k"
	"mymule/internal/md4"
)

// Data from ed3k. Anybody can claim that a BLAKE3 root is an eD2K file's, and
// data that is right under a false root would spoil what eD2K brings: one
// wrong block fails a 9.28 MB part. So what comes over ed3k is kept beside the
// download, one file for each eD2K part, and only a whole part that has the
// eD2K hash too goes into the download. A whole part that has not proves the
// root to be another file's (ed3k §14.4). Until then nothing is thrown away
// because a source is gone, and eD2K goes on as if ed3k were not there.

// ErrPairFalse: the data of the BLAKE3 root is not that of the eD2K hash.
var ErrPairFalse = errors.New("the ed3k file is not the eD2K file")

const (
	maxSides    = 3 // roots of one download with data beside it
	maxBadRoots = 32
	sideSuffix  = ".ed3k" // of the folder with the data

	// While the eD2K hashes are known, whole parts do not stay here. What a
	// root may have in parts that are not whole is this much, or a quarter of
	// the file; at that, it starts no other parts (see mayStartLocked).
	maxPartial = 128 << 20
	leadParts  = 4
	// saveParts is how many parts go into the download before its state is
	// saved, which is when they are deleted here.
	saveParts = 16
)

// A side is the data of one root. PartFile.mu protects it.
type side struct {
	root [32]byte
	have RangeSet // on disk; matched root when it was written
	now  RangeSet // of have: written in this run, so surely what matched
	busy map[int]bool
	open bool // in use by a job
	good bool // a part of it had the eD2K hash too
}

type sideMeta struct {
	Root string     `json:"root"`
	Have [][2]int64 `json:"have"`
	Good bool       `json:"good,omitempty"`
}

// Root returns the BLAKE3 root that came with the link, if any.
func (pf *PartFile) Root() ([32]byte, bool) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.root, pf.root != [32]byte{}
}

// SideRoots returns the roots there is data of, the one with most first.
func (pf *PartFile) SideRoots() [][32]byte {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	var out [][32]byte
	most := int64(-1)
	for _, s := range pf.sides {
		if n := s.have.Total(); n > most {
			most = n
			out = append([][32]byte{s.root}, out...)
		} else {
			out = append(out, s.root)
		}
	}
	return out
}

// BadRoot reports a root found to be another file's.
func (pf *PartFile) BadRoot(root [32]byte) bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.badRoots[root]
}

// openSide returns the data of root, to be filled; nil for a root found to be
// another file's.
func (pf *PartFile) openSide(root [32]byte) *side {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if root == [32]byte{} || pf.badRoots[root] || pf.f == nil {
		return nil
	}
	s := pf.sideLocked(root)
	if s == nil {
		s = &side{root: root, busy: map[int]bool{}}
		pf.sides = append(pf.sides, s)
	}
	s.open = true
	return s
}

// makeRoomLocked is called before the first data of s: of too many roots with
// data, one that proved nothing goes first, then the one with least.
func (pf *PartFile) makeRoomLocked(s *side) {
	for {
		n, worst := 0, (*side)(nil)
		for _, o := range pf.sides {
			if o == s || len(o.have) == 0 {
				continue
			}
			n++
			if worst == nil || worst.good && !o.good || worst.good == o.good && o.have.Total() < worst.have.Total() {
				worst = o
			}
		}
		if n < maxSides {
			return
		}
		pf.removeSideLocked(worst)
	}
}

// freeSides gives up data on a nearly full disk: with eD2K's hashes known,
// the parts that are not whole; else, of roots that proved nothing, all but
// the one with most.
func (pf *PartFile) freeSides() {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.hashSet != nil || pf.rootIsPartHash() {
		for _, s := range append([]*side(nil), pf.sides...) {
			for p := range pf.verified {
				if pf.partialLocked(s, p) > 0 {
					pf.clearSideLocked(s, p)
				}
			}
			if len(s.have) == 0 && !s.good && !s.open {
				pf.removeSideLocked(s)
			}
		}
		return
	}
	var keep *side
	for _, s := range pf.sides {
		if keep == nil || s.good && !keep.good || s.good == keep.good && s.have.Total() > keep.have.Total() {
			keep = s
		}
	}
	for _, s := range append([]*side(nil), pf.sides...) {
		if !s.good && s != keep {
			pf.removeSideLocked(s)
		}
	}
}

// partialLocked is how much s has of part p, if that is not all of it and the
// part is not verified.
func (pf *PartFile) partialLocked(s *side, p int) int64 {
	pr := pf.partRange(p)
	if n := s.have.Covered(pr); !pf.verified[p] && n < pr.Len() {
		return n
	}
	return 0
}

// mayStartLocked reports whether s may begin part p, of which it has nothing.
// At the limit it still may begin the last part and the first ones open, in
// the order they are fetched: a source with all of the file always goes on.
func (pf *PartFile) mayStartLocked(s *side, p int) bool {
	limit := max(maxPartial, pf.Size/4)
	if p == len(pf.verified)-1 || pf.hashSet == nil && !pf.rootIsPartHash() || s.have.Total() <= limit {
		return true
	}
	partial, before := int64(0), 0
	for q := range pf.verified {
		partial += pf.partialLocked(s, q)
		if q < p && !pf.verified[q] && !s.have.Contains(pf.partRange(q)) {
			before++
		}
	}
	return partial <= limit || before < leadParts
}

// ---- parts that are in the download ----
//
// What is here of a verified part is deleted only when the saved state says
// that the part is verified: a crash then loses nothing. Before, it is
// compared with the part: a root whose data differs is another file's.

type sidePart struct {
	s *side
	p int
}

func (pf *PartFile) settledLocked() (out []sidePart) {
	for _, s := range pf.sides {
		for p, ok := range pf.verified {
			if ok && !s.busy[p] && s.have.Covered(pf.partRange(p)) > 0 {
				out = append(out, sidePart{s, p})
			}
		}
	}
	return out
}

// tidySides is called after a save, with what was settledLocked in it.
func (pf *PartFile) tidySides(parts []sidePart) {
	for _, x := range parts {
		pr := pf.partRange(x.p)
		pf.mu.Lock()
		if pf.sideLocked(x.s.root) != x.s || !pf.verified[x.p] {
			pf.mu.Unlock()
			continue
		}
		f, path := pf.f, pf.sidePath(x.s, x.p)
		var ranges []Range
		if pf.checked[x.p] && f != nil {
			for _, r := range x.s.now {
				if r = (Range{max(r.Start, pr.Start), min(r.End, pr.End)}); r.Len() > 0 {
					ranges = append(ranges, r)
				}
			}
		}
		pf.mu.Unlock()
		same, known := sameData(f, path, pr.Start, ranges)
		pf.mu.Lock()
		if pf.sideLocked(x.s.root) == x.s {
			if known && !same {
				pf.sideFalseLocked(x.s)
			} else {
				x.s.good = x.s.good || known
				pf.clearSideLocked(x.s, x.p)
			}
		}
		pf.mu.Unlock()
	}
}

// sameData compares ranges of f with the file at path, whose first byte is at
// start in f. known is false when there was nothing, or it cannot be read.
func sameData(f *os.File, path string, start int64, ranges []Range) (same, known bool) {
	if len(ranges) == 0 {
		return false, false
	}
	g, err := openRegular(path, os.O_RDONLY, false)
	if err != nil {
		return false, false
	}
	defer g.Close()
	a, b := make([]byte, 64<<10), make([]byte, 64<<10)
	for _, r := range ranges {
		for pos := r.Start; pos < r.End; {
			n := min(int64(len(a)), r.End-pos)
			if _, err := f.ReadAt(a[:n], pos); err != nil {
				return false, false
			}
			if _, err := g.ReadAt(b[:n], pos-start); err != nil {
				return false, false
			}
			if string(a[:n]) != string(b[:n]) {
				return false, true
			}
			pos += n
		}
	}
	return true, true
}

// closeSide ends the use of s. Without data it was a mere claim.
func (pf *PartFile) closeSide(s *side) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	s.open = false
	if len(s.have) == 0 && !s.good {
		pf.removeSideLocked(s)
	}
}

func (pf *PartFile) sideLocked(root [32]byte) *side {
	for _, s := range pf.sides {
		if s.root == root {
			return s
		}
	}
	return nil
}

// removeSideLocked deletes the data of s.
func (pf *PartFile) removeSideLocked(s *side) {
	for i, o := range pf.sides {
		if o == s {
			pf.sides = append(pf.sides[:i:i], pf.sides[i+1:]...)
			os.RemoveAll(pf.sideDir(s))
			os.Remove(pf.sidesDir()) // when it is empty
			pf.dirty = true
			return
		}
	}
}

// sideFalseLocked: s is of another file.
func (pf *PartFile) sideFalseLocked(s *side) {
	if len(pf.badRoots) >= maxBadRoots {
		for root := range pf.badRoots {
			delete(pf.badRoots, root)
			break
		}
	}
	if pf.badRoots == nil {
		pf.badRoots = map[[32]byte]bool{}
	}
	pf.badRoots[s.root], pf.dirty = true, true
	if pf.root == s.root {
		pf.root = [32]byte{}
	}
	pf.removeSideLocked(s)
}

// clearSideLocked deletes what s has of part p.
func (pf *PartFile) clearSideLocked(s *side, p int) {
	pr := pf.partRange(p)
	if s.have.Covered(pr) == 0 {
		return
	}
	s.have.Remove(pr)
	s.now.Remove(pr)
	os.Remove(pf.sidePath(s, p))
	pf.dirty = true
}

func (pf *PartFile) sidesDir() string { return strings.TrimSuffix(pf.dataPath, ".part") + sideSuffix }

func (pf *PartFile) sideDir(s *side) string {
	return filepath.Join(pf.sidesDir(), hex.EncodeToString(s.root[:]))
}

func (pf *PartFile) sidePath(s *side, p int) string {
	return filepath.Join(pf.sideDir(s), strconv.Itoa(p))
}

func (pf *PartFile) sidesMetaLocked() (out []sideMeta) {
	for _, s := range pf.sides {
		if len(s.have) == 0 && !s.good {
			continue
		}
		m := sideMeta{Root: hex.EncodeToString(s.root[:]), Good: s.good}
		for _, r := range s.have {
			m.Have = append(m.Have, [2]int64{r.Start, r.End})
		}
		out = append(out, m)
	}
	return out
}

// loadSides takes what the state file says of ed3k. The bytes themselves are
// checked again before they are used.
func (pf *PartFile) loadSides(m *partMeta) {
	if root, ok := parseRoot(m.Root); ok {
		pf.root = root
	}
	for _, s := range m.BadRoots {
		if root, ok := parseRoot(s); ok && len(pf.badRoots) < maxBadRoots {
			if pf.badRoots == nil {
				pf.badRoots = map[[32]byte]bool{}
			}
			pf.badRoots[root] = true
		}
	}
	for _, sm := range m.Sides {
		root, ok := parseRoot(sm.Root)
		if !ok || pf.badRoots[root] || pf.sideLocked(root) != nil || len(pf.sides) >= maxSides {
			continue
		}
		s := &side{root: root, busy: map[int]bool{}, good: sm.Good}
		for _, r := range sm.Have {
			if r[0] >= 0 && r[1] > r[0] && r[0] < pf.Size {
				s.have.Add(Range{r[0], min(r[1], pf.Size)})
			}
		}
		for p := range pf.verified {
			if pf.verified[p] {
				os.Remove(pf.sidePath(s, p)) // left by a crash
			}
			if _, err := os.Lstat(pf.sidePath(s, p)); err != nil {
				s.have.Remove(pf.partRange(p))
			}
		}
		if len(s.have) > 0 || s.good {
			pf.sides = append(pf.sides, s)
		}
	}
}

func parseRoot(s string) (root [32]byte, ok bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return root, false
	}
	return [32]byte(b), true
}

// sweepSides removes ed3k data in dir whose download is gone.
func sweepSides(dir string) {
	dirs, _ := filepath.Glob(filepath.Join(dir, "*"+sideSuffix))
	for _, d := range dirs {
		base := strings.TrimSuffix(d, sideSuffix)
		if _, err := ed2k.ParseHash(filepath.Base(base)); err != nil {
			continue // not ours
		}
		if _, err := os.Lstat(base + ".part.json"); errors.Is(err, os.ErrNotExist) {
			os.RemoveAll(d)
		}
	}
}

// pieces calls f with each piece of data at off that lies in one part.
func (pf *PartFile) pieces(data []byte, off int64, f func(p int, r Range, piece []byte) error) error {
	end := off + int64(len(data))
	if len(data) == 0 || off < 0 || end > pf.Size || end < off {
		return errors.New("out of bounds")
	}
	for pos := off; pos < end; {
		p := int(pos / ed2k.PartSize)
		r := Range{pos, min(end, pf.partRange(p).End)}
		if err := f(p, r, data[pos-off:r.End-off]); err != nil {
			return err
		}
		pos = r.End
	}
	return nil
}

var errNotHere = errors.New("range not available")

// readSide reads what s has, and what eD2K verified.
func (pf *PartFile) readSide(s *side, b []byte, off int64) (int, error) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.f == nil {
		return 0, errNotHere
	}
	err := pf.pieces(b, off, func(p int, r Range, piece []byte) error {
		if pf.verified[p] {
			_, err := pf.f.ReadAt(piece, r.Start)
			return err
		}
		if !s.have.Contains(r) {
			return errNotHere
		}
		f, err := openRegular(pf.sidePath(s, p), os.O_RDONLY, false)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.ReadAt(piece, r.Start-pf.partRange(p).Start)
		return err
	})
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// writeSide stores a block that matched the root of s. It returns how many
// bytes are new to the download. A part it completes is checked at once.
func (pf *PartFile) writeSide(s *side, b []byte, off int64) (fresh int64, err error) {
	pf.mu.Lock()
	switch {
	case pf.f == nil:
		err = errors.New("file closed")
	case pf.sideLocked(s.root) != s:
		err = ErrPairFalse
	default:
		err = pf.pieces(b, off, func(p int, r Range, piece []byte) error {
			if pf.verified[p] {
				// Right under the eD2K hash. If this is something else, the
				// two hashes are of two files.
				have := make([]byte, len(piece))
				_, rerr := pf.f.ReadAt(have, r.Start)
				if rerr != nil || string(have) == string(piece) {
					s.good = s.good || rerr == nil
					return nil
				}
				// Verified in this run, or only as the state file says?
				if ok, _ := pf.checkPartLocked(p); ok {
					pf.sideFalseLocked(s)
					return ErrPairFalse
				}
				pf.verified[p], pf.checked[p] = false, false
				pf.restartPartLocked(p) // damaged on the disk
			}
			if len(s.have) == 0 {
				pf.makeRoomLocked(s)
			}
			if s.have.Covered(pf.partRange(p)) == 0 && !pf.mayStartLocked(s, p) {
				return errManyPartial
			}
			if err := os.MkdirAll(pf.sideDir(s), 0o700); err != nil {
				return err
			}
			f, err := openRegular(pf.sidePath(s, p), os.O_RDWR, true)
			if err != nil {
				return err
			}
			_, err = f.WriteAt(piece, r.Start-pf.partRange(p).Start)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
			if n := r.Len() - max(s.have.Covered(r), pf.done.Covered(r)); n > 0 {
				fresh += n
			}
			s.have.Add(r)
			s.now.Add(r)
			pf.dirty = true
			return nil
		})
	}
	pf.mu.Unlock()
	if err != nil {
		return fresh, err
	}
	return fresh, partsOf(off, off+int64(len(b)), func(p int) error { return pf.settle(s, p) })
}

var errManyPartial = errors.New("much ed3k data in parts that do not get whole: no more of them begun")

// partsOf calls f for each part of off to end.
func partsOf(off, end int64, f func(p int) error) error {
	for p := int(off / ed2k.PartSize); p <= int((end-1)/ed2k.PartSize); p++ {
		if err := f(p); err != nil {
			return err
		}
	}
	return nil
}

// settle checks part p of s, when all of it is here and its eD2K hash known:
// it goes into the download, or proves s false.
func (pf *PartFile) settle(s *side, p int) error {
	pr := pf.partRange(p)
	pf.mu.Lock()
	want, known := pf.wantLocked(p)
	switch {
	case pf.sideLocked(s.root) != s:
		defer pf.mu.Unlock()
		if pf.badRoots[s.root] {
			return ErrPairFalse
		}
		return nil
	case pf.f == nil || pf.verified[p] || !known || s.busy[p] || !s.have.Contains(pr):
		pf.mu.Unlock()
		return nil
	}
	s.busy[p] = true
	sure := s.now.Contains(pr)
	path := pf.sidePath(s, p)
	pf.mu.Unlock()

	h, err := copyPart(nil, 0, path, pr.Len())
	if err == nil && h == want {
		err = pf.adopt(p, path, want)
	}

	pf.mu.Lock()
	defer pf.mu.Unlock()
	delete(s.busy, p)
	switch {
	case h == want:
		s.good = s.good || err == nil
		return err // it stays here until the state is saved, or for another try
	case pf.verified[p]:
		return nil // tidySides compares it
	case err == nil && sure:
		pf.sideFalseLocked(s)
		return ErrPairFalse
	}
	// Written in an earlier run, or unreadable: the disk may be to blame.
	pf.clearSideLocked(s, p)
	return err
}

// adopt copies part p, checked to have the hash want, from path into the
// download, over whatever eD2K peers sent of it so far.
func (pf *PartFile) adopt(p int, path string, want ed2k.Hash) error {
	pr := pf.partRange(p)
	pf.mu.Lock()
	for pf.verifying[p] { // eD2K's own copy is being hashed
		pf.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		pf.mu.Lock()
	}
	if pf.f == nil || pf.deleted || pf.verified[p] {
		defer pf.mu.Unlock()
		if pf.verified[p] {
			return nil
		}
		return errors.New("file closed")
	}
	// As a part being hashed: nobody writes into it, nor asks for it.
	if pf.verifying == nil {
		pf.verifying = map[int]bool{}
	}
	pf.verifying[p] = true
	pf.done.Add(pr)
	pf.aichDropLocked(p)
	f := pf.f
	pf.mu.Unlock()

	h, err := copyPart(f, pr.Start, path, pr.Len())
	if err == nil && h != want {
		err = errors.New("part changed on disk")
	}

	pf.mu.Lock()
	defer pf.mu.Unlock()
	delete(pf.verifying, p)
	if pf.f != f || pf.deleted {
		return errors.New("file closed")
	}
	if err != nil {
		pf.restartPartLocked(p)
		return err
	}
	pf.applyVerifyLocked(p, true)
	return nil
}

// restartPartLocked forgets part p; nobody is blamed.
func (pf *PartFile) restartPartLocked(p int) {
	pr := pf.partRange(p)
	pf.done.Remove(pr)
	delete(pf.writers, p)
	delete(pf.unknown, p)
	delete(pf.lastWr, p)
	pf.releasePartLocked(pr)
	pf.dirty = true
}

// copyPart hashes the n bytes of the file at path, and writes them to dst at
// off unless dst is nil.
func copyPart(dst *os.File, off int64, path string, n int64) (h ed2k.Hash, err error) {
	f, err := openRegular(path, os.O_RDONLY, false)
	if err != nil {
		return h, err
	}
	defer f.Close()
	m := md4.New()
	w := io.Writer(m)
	if dst != nil {
		w = io.MultiWriter(m, io.NewOffsetWriter(dst, off))
	}
	if _, err = io.CopyN(w, f, n); err != nil {
		return h, err
	}
	copy(h[:], m.Sum(nil))
	return h, nil
}

// settleSides checks the whole parts there are of every root, as when the
// hash set just came. It reports whether the download is complete.
// It ends early when stop says so.
func (pf *PartFile) settleSides(stop func() bool) bool {
	pf.mu.Lock()
	sides := append([]*side(nil), pf.sides...)
	pf.mu.Unlock()
	for _, s := range sides {
		pf.settleAll(s, func() error {
			if stop() {
				return context.Canceled
			}
			return nil
		})
	}
	return pf.Complete()
}

// settleAll settles every part of s, and saves the state now and then: the
// disk then never holds much of the file twice.
func (pf *PartFile) settleAll(s *side, stop func() error) error {
	for p := range pf.verified {
		if err := stop(); err != nil {
			return err
		}
		if err := pf.settle(s, p); err != nil {
			return err
		}
		if p%saveParts == saveParts-1 {
			pf.mu.Lock()
			n := len(pf.settledLocked())
			pf.mu.Unlock()
			if n >= saveParts/2 {
				if err := pf.Save(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// completeSide is settle for all of s. If no eD2K peer gave the hash set, it is
// made from s once that is whole: with the right data it must give the
// eD2K hash.
func (pf *PartFile) completeSide(ctx context.Context, s *side) error {
	settle := func() error { return pf.settleAll(s, ctx.Err) }
	pf.mu.Lock()
	derive := pf.f != nil && pf.sideLocked(s.root) == s && pf.hashSet == nil && !pf.rootIsPartHash() && s.have.Contains(Range{0, pf.Size})
	pf.mu.Unlock()
	if !derive {
		return settle()
	}
	var set []ed2k.Hash
	for p := range pf.verified {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		h, err := copyPart(nil, 0, pf.sidePath(s, p), pf.partRange(p).Len())
		if err != nil {
			pf.mu.Lock()
			pf.clearSideLocked(s, p)
			pf.mu.Unlock()
			return err
		}
		set = append(set, h)
	}
	if pf.Size%ed2k.PartSize == 0 {
		var h ed2k.Hash
		copy(h[:], md4.New().Sum(nil))
		set = append(set, h)
	}
	if validHashSet(pf.Hash, pf.Size, set) {
		if err := pf.SetHashSet(set); err != nil {
			return err
		}
		return settle()
	}
	pf.mu.Lock()
	if pf.hashSet != nil { // a peer gave it meanwhile
		pf.mu.Unlock()
		return settle()
	}
	defer pf.mu.Unlock()
	if s.now.Contains(Range{0, pf.Size}) {
		if pf.sideLocked(s.root) == s {
			pf.sideFalseLocked(s)
		}
		return ErrPairFalse
	}
	for p := range pf.verified {
		if !s.now.Contains(pf.partRange(p)) {
			pf.clearSideLocked(s, p)
		}
	}
	return fmt.Errorf("%s: the ed3k data on disk is damaged; getting it again", pf.Name)
}
