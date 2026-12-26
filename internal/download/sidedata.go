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
	maxSides    = 4 // roots of one download with data beside it
	maxBadRoots = 32
	sideSuffix  = ".ed3k" // of the folder with the data
)

// A side is the data of one root. PartFile.mu protects it.
type side struct {
	root [32]byte
	have RangeSet // on disk; matched root when it was written
	now  RangeSet // of have: written in this run, so surely what matched
	busy map[int]bool
	open bool // in use by a job
}

type sideMeta struct {
	Root string     `json:"root"`
	Have [][2]int64 `json:"have"`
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
// another file's. Of too many roots, the one with least data makes room.
func (pf *PartFile) openSide(root [32]byte) *side {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if root == [32]byte{} || pf.badRoots[root] || pf.f == nil {
		return nil
	}
	s := pf.sideLocked(root)
	if s == nil {
		if len(pf.sides) >= maxSides {
			var least *side
			for _, o := range pf.sides {
				if !o.open && (least == nil || o.have.Total() < least.have.Total()) {
					least = o
				}
			}
			if least == nil {
				return nil
			}
			pf.removeSideLocked(least)
		}
		s = &side{root: root, busy: map[int]bool{}}
		pf.sides = append(pf.sides, s)
	}
	s.open = true
	return s
}

// closeSide ends the use of s. Without data it was a mere claim.
func (pf *PartFile) closeSide(s *side) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	s.open = false
	if len(s.have) == 0 {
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
		if len(s.have) == 0 {
			continue
		}
		m := sideMeta{Root: hex.EncodeToString(s.root[:])}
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
		s := &side{root: root, busy: map[int]bool{}}
		for _, r := range sm.Have {
			if r[0] >= 0 && r[1] > r[0] && r[0] < pf.Size {
				s.have.Add(Range{r[0], min(r[1], pf.Size)})
			}
		}
		for p := range pf.verified {
			if _, err := os.Lstat(pf.sidePath(s, p)); err != nil || pf.verified[p] {
				s.have.Remove(pf.partRange(p))
			}
		}
		if len(s.have) > 0 {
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
				if _, err := pf.f.ReadAt(have, r.Start); err == nil && string(have) != string(piece) {
					pf.sideFalseLocked(s)
					return ErrPairFalse
				}
				return nil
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
	case pf.verified[p]:
		pf.clearSideLocked(s, p)
		return nil
	case h == want:
		return err // the part stays here, for another try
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
func (pf *PartFile) settleSides() bool {
	pf.mu.Lock()
	sides := append([]*side(nil), pf.sides...)
	pf.mu.Unlock()
	for _, s := range sides {
		for p := range pf.verified {
			if pf.settle(s, p) != nil {
				break
			}
		}
	}
	return pf.Complete()
}

// completeSide is settle for all of s. If no eD2K peer gave the hash set, it is
// made from s once that is whole: with the right data it must give the
// eD2K hash.
func (pf *PartFile) completeSide(ctx context.Context, s *side) error {
	settle := func() error {
		for p := range pf.verified {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := pf.settle(s, p); err != nil {
				return err
			}
		}
		return nil
	}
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
