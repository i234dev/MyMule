package download

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"mymule/ed3k/transfer"

	"mymule/internal/ed2k"
	"mymule/internal/md4"
	"mymule/internal/peer"
)

// Downloads that take data from ed3k too. ed3k names a file by its BLAKE3
// root and checks every 256 KiB block against it before the block gets here;
// the eD2K hash of the download must hold as well. That a root belongs to
// an eD2K hash is only somebody's claim until data passed both checks.

// ErrPairFalse: the data of the BLAKE3 root is not that of the eD2K hash.
var ErrPairFalse = errors.New("the ed3k file is not the eD2K file")

// ed3kOwner is the writer of data that came over ed3k. It holds no blocks and
// is never blamed: its data was checked.
const ed3kOwner = "ed3k"

// Root returns the file's BLAKE3 root, if known.
func (pf *PartFile) Root() ([32]byte, bool) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.root, pf.root != [32]byte{}
}

// SetRoot sets the BLAKE3 root to download from ed3k with. It reports false
// for a root already found not to be this file's, or when another is in use.
func (pf *PartFile) SetRoot(root [32]byte) bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if root == [32]byte{} || pf.badRoots[root] || pf.root != [32]byte{} && pf.root != root {
		return false
	}
	if pf.root != root {
		pf.root, pf.proven, pf.rootFails, pf.rootIdle, pf.rootSeen = root, false, 0, 0, 0
	}
	return true
}

// BadRoot reports a root found to be another file's.
func (pf *PartFile) BadRoot(root [32]byte) bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.badRoots[root]
}

// maxIdleRoot is how many tries in a row an unproven root may bring nothing
// before the data it left is given up, for another root or eD2K.
const maxIdleRoot = 3

// ForgetRoot is called after each try with a root that was only claimed: it is
// dropped when no data came for it, or no more does, so that another claim
// can be tried.
func (pf *PartFile) ForgetRoot(root [32]byte) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.root != root || pf.rootKept || pf.proven {
		return
	}
	if held := pf.b3.Total(); held > 0 {
		if held > pf.rootSeen {
			pf.rootSeen, pf.rootIdle = held, 0
			return
		}
		if pf.rootIdle++; pf.rootIdle < maxIdleRoot {
			return
		}
		pf.forgetB3Locked()
	}
	pf.root = [32]byte{}
}

// ---- proving a root ----
//
// Anybody can claim that a root is an eD2K file's. A false one must not
// spoil what eD2K brings: one wrong block fails a 9.28 MB part. So until
// data passed both hashes, ed3k only fills parts eD2K has nothing of, at most
// maxHolds at a time, each held for it for a limited time. A part it filled
// alone settles it either way. So does a part eD2K verified, checked
// against the root.

const (
	maxHolds     = 2
	holdIdle     = 2 * time.Minute  // without a block, eD2K may take the part
	holdMax      = 10 * time.Minute // in all
	maxRootFails = 3                // parts of both networks that failed, to drop the root
	maxBadRoots  = 32
)

type b3Hold struct{ since, last time.Time }

func (h *b3Hold) live(now time.Time) bool {
	return h != nil && now.Sub(h.last) < holdIdle && now.Sub(h.since) < holdMax
}

func (pf *PartFile) proveRootLocked() {
	if !pf.proven || !pf.rootKept {
		pf.proven, pf.rootKept, pf.dirty = true, true, true
	}
	pf.b3Hold = nil
}

// wantsLocked reports whether ed3k may write into part p now, and holds the
// part for it while its root is unproven.
func (pf *PartFile) wantsLocked(p int, now time.Time) bool {
	if pf.verified[p] || pf.verifying[p] {
		return true // read, to compare
	}
	if pf.aichHeldLocked(p, now) {
		return false // its blocks are being sorted out
	}
	pr := pf.partRange(p)
	theirs := pf.done.Covered(pr) > pf.b3.Covered(pr)
	if pf.proven {
		return !(pf.isolate[p] && theirs) // an isolated part is one peer's
	}
	if pf.b3Hold[p].live(now) {
		return true
	}
	if theirs {
		return false
	}
	for start := pr.Start; start < pr.End; start += peer.BlockSize {
		if o, taken := pf.reserved[start]; taken && !pf.staleLocked(start, o, now) {
			return false
		}
	}
	if pf.b3Hold[p] != nil {
		return true // its time is over, but nobody else took it
	}
	if pf.hashSet == nil && !pf.rootIsPartHash() && pf.done.Total() == pf.b3.Total() {
		return true // no eD2K source so far, nor a hash to prove a part with
	}
	held := 0
	for _, h := range pf.b3Hold {
		if h.live(now) {
			held++
		}
	}
	if held >= maxHolds {
		return false
	}
	if pf.b3Hold == nil {
		pf.b3Hold = map[int]*b3Hold{}
	}
	pf.b3Hold[p] = &b3Hold{now, now}
	return true
}

// onlyB3Locked reports whether part p has data, all of it from an unproven root.
func (pf *PartFile) onlyB3Locked(p int) bool {
	pr := pf.partRange(p)
	n := pf.b3.Covered(pr)
	return !pf.proven && n > 0 && n == pf.done.Covered(pr)
}

// heldForB3Locked reports whether eD2K has to leave part p to ed3k.
func (pf *PartFile) heldForB3Locked(p int, now time.Time) bool {
	h := pf.b3Hold[p]
	if h == nil && pf.onlyB3Locked(p) {
		// From when there was no eD2K source: now its time runs.
		h = &b3Hold{now, now}
		if pf.b3Hold == nil {
			pf.b3Hold = map[int]*b3Hold{}
		}
		pf.b3Hold[p] = h
	}
	return h.live(now)
}

// takeFromB3Locked gives a part whose hold ended to eD2K, from its start: a
// part of two networks would prove nothing.
func (pf *PartFile) takeFromB3Locked(p int) {
	if pf.onlyB3Locked(p) {
		pf.restartPartLocked(p)
	}
	delete(pf.b3Hold, p)
}

// partsOf calls f for each part of off to end until it returns false.
func partsOf(off, end int64, f func(p int) bool) bool {
	for p := int(off / ed2k.PartSize); p <= int((end-1)/ed2k.PartSize); p++ {
		if !f(p) {
			return false
		}
	}
	return true
}

// forgetB3Locked gives up what came from ed3k and is in no verified part.
func (pf *PartFile) forgetB3Locked() {
	for p := range pf.verified {
		if !pf.verified[p] && !pf.verifying[p] && pf.b3.Covered(pf.partRange(p)) > 0 {
			pf.restartPartLocked(p)
		}
	}
	pf.b3, pf.b3Hold = nil, nil
}

// dropRootLocked forgets a root that is not this file's.
func (pf *PartFile) dropRootLocked() {
	if pf.root == [32]byte{} {
		return
	}
	if pf.badRoots == nil {
		pf.badRoots = map[[32]byte]bool{}
	}
	if len(pf.badRoots) >= maxBadRoots {
		for root := range pf.badRoots {
			delete(pf.badRoots, root)
			break
		}
	}
	pf.badRoots[pf.root] = true
	pf.root, pf.rootKept, pf.proven, pf.dirty = [32]byte{}, false, false, true
	// What came for it and is in no verified part is of another file.
	pf.forgetB3Locked()
}

// restartPartLocked forgets what was downloaded of a part.
func (pf *PartFile) restartPartLocked(p int) {
	pr := pf.partRange(p)
	pf.done.Remove(pr)
	pf.b3.Remove(pr)
	delete(pf.writers, p)
	delete(pf.unknown, p)
	delete(pf.lastWr, p)
	for start := pr.Start; start < pr.End; start += peer.BlockSize {
		delete(pf.reserved, start)
		delete(pf.resAt, start)
	}
	pf.dirty = true
}

// readDone reads data that is on disk, checked or not.
func (pf *PartFile) readDone(p []byte, off int64) (int, error) {
	pf.mu.Lock()
	f := pf.f
	ok := f != nil && off >= 0 && len(p) > 0 && pf.done.Contains(Range{off, off + int64(len(p))})
	pf.mu.Unlock()
	if !ok {
		return 0, errors.New("range not available")
	}
	return f.ReadAt(p, off)
}

// writeChecked stores data that matched the BLAKE3 root. It replaces what
// eD2K peers sent for the same bytes, which was not checked yet, and they
// write there no more. It returns how many bytes were new, and whether the
// file is complete now.
func (pf *PartFile) writeChecked(root [32]byte, off int64, data []byte) (fresh int64, complete bool, err error) {
	end := off + int64(len(data))
	pf.mu.Lock()
	switch {
	case pf.f == nil:
		err = errors.New("file closed")
	case len(data) == 0 || off < 0 || end > pf.Size || end < off:
		err = errors.New("write out of bounds")
	case pf.root != root:
		err = ErrPairFalse
	case !partsOf(off, end, func(p int) bool { return pf.wantsLocked(p, time.Now()) }):
		err = transfer.ErrUnwanted // eD2K took the part meanwhile
	}
	if err != nil {
		pf.mu.Unlock()
		return 0, false, err
	}
	for pos := off; pos < end; {
		p := int(pos / ed2k.PartSize)
		r := Range{pos, min(end, pf.partRange(p).End)}
		piece := data[pos-off : r.End-off]
		pos = r.End
		if pf.verifying[p] {
			continue // complete, and being checked: its outcome decides
		}
		if pf.verified[p] {
			// Right under the eD2K hash. If it is something else, the two
			// hashes are of two files.
			have := make([]byte, len(piece))
			if _, rerr := pf.f.ReadAt(have, r.Start); rerr == nil && string(have) != string(piece) {
				pf.dropRootLocked()
				pf.mu.Unlock()
				return fresh, false, ErrPairFalse
			}
			continue
		}
		if _, err := pf.f.WriteAt(piece, r.Start); err != nil {
			pf.mu.Unlock()
			return fresh, false, err
		}
		fresh += r.Len() - pf.done.Covered(r)
		pf.done.Add(r)
		pf.b3.Add(r)
		pf.dirty = true
		if h := pf.b3Hold[p]; h != nil {
			h.last = time.Now()
		}
		if pf.writers[p] == nil {
			pf.writers[p] = map[string]bool{}
		}
		pf.writers[p][ed3kOwner] = true
		if pf.isolate[p] {
			pf.lastWr[p] = time.Now()
		}
		// Blocks that are whole now are nobody's: the peer asked for one
		// drops what it still gets of it.
		for blk := pf.blockAt(r.Start); ; blk = pf.blockAt(blk.End) {
			if pf.done.Contains(blk) {
				delete(pf.reserved, blk.Start)
				delete(pf.resAt, blk.Start)
			}
			if blk.End >= r.End {
				break
			}
		}
	}
	jobs := pf.completedLocked(off, end)
	f := pf.f
	pf.mu.Unlock()
	pf.verifyUnlocked(f, jobs)
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.root != root {
		return fresh, false, ErrPairFalse
	}
	return fresh, pf.completeLocked(), nil
}

// completedLocked marks the parts of off to end that are whole and can be
// checked, and returns them to be hashed.
func (pf *PartFile) completedLocked(off, end int64) []verifyJob {
	var jobs []verifyJob
	for p := int(off / ed2k.PartSize); p <= int((end-1)/ed2k.PartSize); p++ {
		if pf.verified[p] || pf.verifying[p] || !pf.done.Contains(pf.partRange(p)) {
			continue
		}
		want, known := pf.wantLocked(p)
		if !known {
			continue // can't verify yet; SetHashSet will do it
		}
		if pf.verifying == nil {
			pf.verifying = map[int]bool{}
		}
		pf.verifying[p] = true
		jobs = append(jobs, verifyJob{p, want})
	}
	return jobs
}

// deriveHashSet makes the hash set of a file whose bytes are all here but
// that no eD2K peer gave the hash set of. With the data of root it must give
// the eD2K hash, or the two are of different files. It reports whether the
// file is complete then.
func (pf *PartFile) deriveHashSet(ctx context.Context, root [32]byte) (bool, error) {
	pf.mu.Lock()
	f := pf.f
	if f == nil || pf.rootIsPartHash() || pf.hashSet != nil || !pf.done.Contains(Range{0, pf.Size}) || len(pf.verifying) > 0 {
		defer pf.mu.Unlock()
		return pf.completeLocked(), nil
	}
	// Nothing is written into the parts meanwhile, so what they hash to is
	// what they are.
	if pf.verifying == nil {
		pf.verifying = map[int]bool{}
	}
	for p := range pf.verified {
		pf.verifying[p] = true
	}
	pf.mu.Unlock()

	set := make([]ed2k.Hash, 0, NumParts(pf.Size)+1)
	var err error
	for p := range NumParts(pf.Size) {
		if err = ctx.Err(); err != nil {
			break
		}
		var h ed2k.Hash
		if h, err = partHash(f, pf.partRange(p)); err != nil {
			break
		}
		set = append(set, h)
	}
	if pf.Size%ed2k.PartSize == 0 {
		var h ed2k.Hash
		copy(h[:], md4.New().Sum(nil))
		set = append(set, h)
	}

	pf.mu.Lock()
	defer pf.mu.Unlock()
	pf.verifying = nil
	if err != nil {
		return false, err
	}
	if pf.f != f || pf.deleted {
		return false, errors.New("file closed")
	}
	if validHashSet(pf.Hash, pf.Size, set) {
		if pf.hashSet == nil {
			pf.hashSet = set
		}
		all := pf.b3.Contains(Range{0, pf.Size})
		for p := range pf.verified {
			pf.applyVerifyLocked(p, true)
		}
		if all && pf.root == root {
			pf.proveRootLocked()
		}
		return pf.completeLocked(), nil
	}
	if pf.hashSet != nil {
		// A peer gave the right one meanwhile: parts that differ go.
		for p := range pf.verified {
			pf.applyVerifyLocked(p, set[p] == pf.hashSet[p])
		}
		return pf.completeLocked(), nil
	}
	pf.corrupt++
	if pf.root == root && pf.b3.Contains(Range{0, pf.Size}) {
		pf.dropRootLocked()
		return false, ErrPairFalse
	}
	// Some of it was not checked against the root in this run.
	for p := range pf.verified {
		if !pf.b3.Contains(pf.partRange(p)) {
			pf.restartPartLocked(p)
		}
	}
	return false, errors.New("the file does not match its eD2K hash; downloading the unchecked parts again")
}

func partHash(f *os.File, r Range) (h ed2k.Hash, err error) {
	m := md4.New()
	if _, err = io.Copy(m, io.NewSectionReader(f, r.Start, r.Len())); err == nil {
		copy(h[:], m.Sum(nil))
	}
	return h, err
}

// An ED3KFile is a download as ed3k fills it: the staging file of
// ed3k/transfer. WriteAt takes only data checked against Root.
type ED3KFile struct {
	m    *Manager
	f    *File
	Hash ed2k.Hash
	Root [32]byte
	Name string
	Size int64
}

// ReadAt reads what is on disk, checked or not.
func (e *ED3KFile) ReadAt(p []byte, off int64) (int, error) { return e.f.pf.readDone(p, off) }

// WriteAt stores a checked block and finishes the download when it was the
// last one.
func (e *ED3KFile) WriteAt(p []byte, off int64) (int, error) {
	if e.m.diskLow.Load() {
		return 0, errors.New("disk nearly full")
	}
	fresh, complete, err := e.f.pf.writeChecked(e.Root, off, p)
	e.f.bytes.Add(fresh)
	e.m.received.Add(fresh)
	if err != nil {
		return 0, err
	}
	if complete {
		e.finish()
	}
	return len(p), nil
}

// finish finishes the download, unless MyMule is stopping: it is then
// finished at the next start.
func (e *ED3KFile) finish() {
	e.m.mu.Lock()
	defer e.m.mu.Unlock()
	if !e.m.closing {
		e.m.goFinish(e.f)
	}
}

// Wants reports whether ed3k may bring the block at off now, and Checked takes
// that what is on disk there matches Root (transfer.Chooser).
func (e *ED3KFile) Wants(off int64, n int) bool {
	pf := e.f.pf
	pf.mu.Lock()
	defer pf.mu.Unlock()
	now := time.Now()
	return pf.root == e.Root && partsOf(off, off+int64(n), func(p int) bool { return pf.wantsLocked(p, now) })
}

func (e *ED3KFile) Checked(off int64, n int) {
	pf := e.f.pf
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.root != e.Root {
		return
	}
	if partsOf(off, off+int64(n), func(p int) bool { return pf.verified[p] }) {
		pf.proveRootLocked() // right under both hashes
	}
	// Of a part still open: eD2K peers need not send it again, nor may
	// they change it.
	partsOf(off, off+int64(n), func(p int) bool {
		r := Range{max(off, pf.partRange(p).Start), min(off+int64(n), pf.partRange(p).End)}
		if pf.proven && !pf.verified[p] && !pf.verifying[p] && pf.done.Contains(r) {
			pf.b3.Add(r)
		}
		return true
	})
}

// Bad reports that Root was found to be another file's.
func (e *ED3KFile) Bad() bool { return e.f.pf.BadRoot(e.Root) }

// Complete is called once every block is here and was checked. It may read the
// whole file.
func (e *ED3KFile) Complete(ctx context.Context) error {
	complete, err := e.f.pf.deriveHashSet(ctx, e.Root)
	if complete {
		e.finish()
	}
	return err
}

// ED3KWant is a download that ed3k may help with.
type ED3KWant struct {
	Hash     ed2k.Hash
	Root     [32]byte // zero: not known yet
	Name     string
	Size     int64
	Priority int
}

// ED3KWants lists the running downloads.
func (m *Manager) ED3KWants() []ED3KWant {
	if m.diskLow.Load() {
		return nil
	}
	m.mu.Lock()
	var files []*File
	for _, f := range m.byPriorityLocked() {
		if !f.finished && !f.finishing && !f.paused {
			files = append(files, f)
		}
	}
	m.mu.Unlock()
	out := make([]ED3KWant, 0, len(files))
	for _, f := range files {
		root, _ := f.pf.Root()
		out = append(out, ED3KWant{Hash: f.pf.Hash, Root: root, Name: f.pf.Name, Size: f.pf.Size, Priority: f.pf.Priority()})
	}
	return out
}

// ED3KBadRoot reports whether root was found not to be download h's file.
func (m *Manager) ED3KBadRoot(h ed2k.Hash, root [32]byte) bool {
	m.mu.Lock()
	f := m.files[h]
	m.mu.Unlock()
	return f != nil && f.pf.BadRoot(root)
}

// ED3KOpen returns the running download h to be filled with the data of
// root, or nil: it is not running, or root is not its file's.
func (m *Manager) ED3KOpen(h ed2k.Hash, root [32]byte) *ED3KFile {
	m.mu.Lock()
	f := m.files[h]
	ok := f != nil && !f.finished && !f.finishing && !f.paused && !m.closing
	m.mu.Unlock()
	if !ok || !f.pf.SetRoot(root) {
		return nil
	}
	f.ed3k.Store(true)
	return &ED3KFile{m: m, f: f, Hash: h, Root: root, Name: f.pf.Name, Size: f.pf.Size}
}

// Close ends the use of the download by ed3k.
func (e *ED3KFile) Close() {
	e.f.ed3k.Store(false)
	e.f.pf.ForgetRoot(e.Root)
}

// ED3KRunning reports whether download h may go on.
func (m *Manager) ED3KRunning(h ed2k.Hash) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[h]
	return f != nil && !f.finished && !f.finishing && !f.paused && !m.closing && !m.diskLow.Load()
}

// ThrottleDownload waits for the download limit, for n bytes received.
func (m *Manager) ThrottleDownload(n int) { m.dlLimit.Wait(n) }

// ED3KStatus is the state of ed3k for the status pages.
type ED3KStatus struct {
	Error     string `json:"error,omitempty"` // why it does not run although it is on
	ID        string `json:"id"`
	Port      uint16 `json:"port"`
	Contacts  int    `json:"contacts"`          // nodes known
	Open      bool   `json:"open"`              // others can connect to us
	Shared    int    `json:"shared"`            // files shared on ed3k
	ToHash    int    `json:"to_hash"`           // files still to be read once for ed3k
	Hashing   string `json:"hashing,omitempty"` // the one being read
	Downloads int    `json:"downloads"`         // downloads getting data, or waiting for it
	Sent      int64  `json:"sent"`              // bytes since start
	Received  int64  `json:"received"`
	// Link is our ed3k:node link, for others to join through; empty while
	// nobody can connect to us.
	Link string `json:"link,omitempty"`
}

// Summary is a one-line description: "12 nodes, open, 340 files shared".
func (s *ED3KStatus) Summary() string {
	switch {
	case s == nil:
		return "off"
	case s.Error != "":
		return "not running: " + s.Error
	case s.Contacts == 0:
		return "looking for other nodes"
	}
	state := "not reachable from outside"
	if s.Open {
		state = "open"
	}
	out := fmt.Sprintf("%d nodes, %s, %d files shared", s.Contacts, state, s.Shared)
	if s.ToHash > 0 {
		out += fmt.Sprintf(" (%d to be read)", s.ToHash)
	}
	return out
}

// ED3KStatus returns the state of ed3k, nil when it is off.
func (m *Manager) ED3KStatus() *ED3KStatus {
	if m.cfg.ED3KProblem != "" {
		return &ED3KStatus{Error: m.cfg.ED3KProblem}
	}
	if m.cfg.ED3KStatus == nil {
		return nil
	}
	s := m.cfg.ED3KStatus()
	return &s
}

// ErrED3KOff is returned for an ed3k:node link when ed3k does not run.
var ErrED3KOff = errors.New("ed3k is not running")

// IsNodeLink reports whether link is an ed3k:node link (AddNodeLink).
func IsNodeLink(link string) bool {
	const prefix = "ed3k:node?"
	link = strings.TrimSpace(link)
	return len(link) > len(prefix) && strings.EqualFold(link[:len(prefix)], prefix)
}

// AddNodeLink joins ed3k through the node of an ed3k:node link.
func (m *Manager) AddNodeLink(ctx context.Context, link string) error {
	if m.cfg.ED3KAddNode == nil {
		return ErrED3KOff
	}
	return m.cfg.ED3KAddNode(ctx, strings.TrimSpace(link))
}
