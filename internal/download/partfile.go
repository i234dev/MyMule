// Package download implements file downloading from eD2K peers:
// partial file storage, source management and peer sessions.
package download

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"mymule/internal/aich"
	"mymule/internal/ed2k"
	"mymule/internal/fsutil"
	"mymule/internal/md4"
	"mymule/internal/netutil"
	"mymule/internal/peer"
)

// PartFile is a file being downloaded: the data lives in <hash>.part and
// the state in <hash>.part.json next to it.
type PartFile struct {
	mu sync.Mutex

	Hash    ed2k.Hash
	Name    string
	Size    int64
	Added   time.Time
	hashSet []ed2k.Hash // nil until known; not needed for single-part files

	done     RangeSet // bytes written to disk
	b3       RangeSet // of done: checked against root in this run (see ed3k.go)
	root     [32]byte // BLAKE3 root (ed3k), zero until known
	rootKept bool     // root came with a link, or is proven
	// proven: data passed both root and the eD2K hash (see ed3k.go). Until
	// then ed3k fills whole parts of its own, held for it in b3Hold.
	proven    bool
	b3Hold    map[int]*b3Hold
	rootFails int                 // parts of data from both networks that failed
	rootIdle  int                 // tries of an unproven root that brought nothing
	rootSeen  int64               // bytes in b3 at the last of them
	badRoots  map[[32]byte]bool   // roots found to be another file's
	verified  []bool              // per part: hash checked OK
	checked   []bool              // per part: verified in this run, not just per the state file
	reserved  map[int64]string    // block start -> owner (peer key)
	resAt     map[int64]time.Time // block start -> reserved or last written
	corrupt   int                 // parts that failed verification (stats)
	// verifying: parts complete and being hashed without pf.mu (see
	// writeNew); nothing is written into them meanwhile.
	verifying map[int]bool

	// Who sent the data of each part being downloaded, to find a peer
	// that sends bad data (see blameLocked).
	writers map[int]map[string]bool
	unknown map[int]bool           // part has bytes from before a restart (writer unknown)
	isolate map[int]bool           // part failed with several writers: next time one writer only
	lastWr  map[int]time.Time      // last write into an isolated part
	strikes map[string]int         // per owner: distinct parts it sent alone that failed
	badPart map[string]map[int]int // per owner: failures per part (2 = not given to it again)
	ownerAt map[string]time.Time   // per owner: last data it sent us
	banned  map[string]bool        // owners that sent too many bad parts
	badSets int                    // hash sets received that did not fit
	aich    aichState              // see aich.go

	// priority: Low, Normal or High (see Manager.SetPriority); preview:
	// the first and last parts are downloaded first, then the rest in
	// order, so a video can be watched while it downloads.
	priority int
	preview  bool

	f        *os.File
	dataPath string
	metaPath string
	dirty    bool
	deleted  bool // Delete was called: never write the state again

	// finishing is where Finish is moving the file (saved in the state
	// first, so a crash before the state is removed is known to have
	// finished).
	finishing string

	// saveMu keeps periodic saves one at a time; saves counts the states
	// written, so a save that flushed without pf.mu does not write an
	// older state over a newer one (see Save).
	saveMu sync.Mutex
	saves  uint64
}

type partMeta struct {
	Hash     string     `json:"hash"`
	Name     string     `json:"name"`
	Size     int64      `json:"size"`
	Added    time.Time  `json:"added"`
	HashSet  []string   `json:"hashset,omitempty"`
	Done     [][2]int64 `json:"done"`
	Verified []bool     `json:"verified"`
	// Finishing is the final path the file is being moved to.
	Finishing string `json:"finishing,omitempty"`
	// AICH is the file's AICH hash, once trusted.
	AICH string `json:"aich,omitempty"`
	// AICHOff: the AICH hash turned out wrong, AICH is not used again
	// (nor a hash from peers trusted) for this download.
	AICHOff bool `json:"aich_off,omitempty"`
	// Root is the file's BLAKE3 root (ed3k), in hexadecimal.
	Root string `json:"root,omitempty"`
	// BadRoots are roots found to be another file's.
	BadRoots []string `json:"bad_roots,omitempty"`
	// Priority and Preview: see PartFile.
	Priority int  `json:"priority,omitempty"`
	Preview  bool `json:"preview,omitempty"`
}

// NumParts is the number of 9.28 MB parts (as peers count them).
func NumParts(size int64) int {
	return int((size + ed2k.PartSize - 1) / ed2k.PartSize)
}

func (pf *PartFile) partRange(p int) Range {
	start := int64(p) * ed2k.PartSize
	return Range{start, min(start+ed2k.PartSize, pf.Size)}
}

// freeSpaceMargin is left free on top of a new download's size.
const freeSpaceMargin = 64 << 20

// diskFree is freeSpace, replaced in tests.
var diskFree = freeSpace

func humanBytes(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KB", n>>10)
	}
}

// Create starts a new download in dir.
func Create(dir string, link ed2k.Link) (*PartFile, error) {
	return create(dir, link, true)
}

func create(dir string, link ed2k.Link, checkSpace bool) (*PartFile, error) {
	if !ed2k.ValidSize(link.Size) {
		return nil, fmt.Errorf("invalid file size %d", link.Size)
	}
	// Better to say so now than to fail with a full disk halfway through
	// (and fill the disk for everything else on the machine).
	if free, ok := diskFree(dir); checkSpace && ok && free < uint64(link.Size)+freeSpaceMargin {
		return nil, fmt.Errorf("not enough free space in %s: the file needs %s and %s are free",
			dir, humanBytes(uint64(link.Size)), humanBytes(free))
	}
	base := filepath.Join(dir, link.Hash.String())
	if _, err := os.Stat(base + ".part.json"); err == nil {
		return nil, fmt.Errorf("already downloading %s", link.Hash)
	}
	pf := &PartFile{
		Hash:     link.Hash,
		Name:     netutil.CleanText(link.Name, 1024),
		Size:     link.Size,
		Added:    time.Now(),
		verified: make([]bool, NumParts(link.Size)),
		checked:  make([]bool, NumParts(link.Size)),
		reserved: map[int64]string{},
		resAt:    map[int64]time.Time{},
		writers:  map[int]map[string]bool{},
		unknown:  map[int]bool{},
		isolate:  map[int]bool{},
		lastWr:   map[int]time.Time{},
		strikes:  map[string]int{},
		badPart:  map[string]map[int]int{},
		ownerAt:  map[string]time.Time{},
		banned:   map[string]bool{},
		dataPath: base + ".part",
		metaPath: base + ".part.json",
	}
	pf.trustLinkAICH(link.AICH)
	pf.root, pf.rootKept = link.Root, link.Root != [32]byte{}
	f, err := openRegular(pf.dataPath, os.O_RDWR, true)
	if err != nil {
		return nil, err
	}
	pf.f = f
	if err := pf.saveLocked(); err != nil {
		f.Close()
		return nil, err
	}
	return pf, nil
}

// Open resumes a download from its .part.json state file.
//
// The temporary folder is trusted no further than necessary: links are
// refused (see openRegular), the hash set must match the file hash, and
// parts the state file calls verified are hashed again before any of
// their data is uploaded (and all of them before the file is finished).
func Open(metaPath string) (*PartFile, error) {
	data, err := readRegular(metaPath)
	if err != nil {
		return nil, err
	}
	var m partMeta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", metaPath, err)
	}
	h, err := ed2k.ParseHash(m.Hash)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", metaPath, err)
	}
	if !ed2k.ValidSize(m.Size) {
		return nil, fmt.Errorf("%s: invalid file size %d", metaPath, m.Size)
	}
	pf := &PartFile{
		Hash:     h,
		Name:     netutil.CleanText(m.Name, 1024),
		Size:     m.Size,
		Added:    m.Added,
		verified: make([]bool, NumParts(m.Size)),
		checked:  make([]bool, NumParts(m.Size)),
		reserved: map[int64]string{},
		resAt:    map[int64]time.Time{},
		writers:  map[int]map[string]bool{},
		unknown:  map[int]bool{},
		isolate:  map[int]bool{},
		lastWr:   map[int]time.Time{},
		strikes:  map[string]int{},
		badPart:  map[string]map[int]int{},
		ownerAt:  map[string]time.Time{},
		banned:   map[string]bool{},
		metaPath: metaPath,
		dataPath: strings.TrimSuffix(metaPath, ".json"),
	}
	for _, s := range m.HashSet {
		ph, err := ed2k.ParseHash(s)
		if err != nil {
			return nil, err
		}
		pf.hashSet = append(pf.hashSet, ph)
	}
	if pf.hashSet != nil && !validHashSet(pf.Hash, pf.Size, pf.hashSet) {
		return nil, fmt.Errorf("%s: the hash set does not match the file", metaPath)
	}
	for _, r := range m.Done {
		if r[0] < 0 || r[1] <= r[0] || r[0] >= pf.Size {
			continue // nothing a sound state file says
		}
		pf.done.Add(Range{r[0], min(r[1], pf.Size)})
	}
	copy(pf.verified, m.Verified)
	if m.AICH != "" {
		if h, err := aich.ParseHash(m.AICH); err == nil {
			pf.trustLinkAICH(h)
		}
	}
	pf.aich.off = m.AICHOff
	if b, err := hex.DecodeString(m.Root); err == nil && len(b) == 32 {
		pf.root, pf.rootKept = [32]byte(b), true
	}
	for _, s := range m.BadRoots {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 && len(pf.badRoots) < maxBadRoots {
			if pf.badRoots == nil {
				pf.badRoots = map[[32]byte]bool{}
			}
			pf.badRoots[[32]byte(b)] = true
		}
	}
	pf.priority, pf.preview = min(max(m.Priority, Low), High), m.Preview
	if pf.hashSet == nil && !pf.rootIsPartHash() {
		// Verified against what? Without the hash set they cannot be
		// checked again, nor uploaded: they wait for it like the others.
		clear(pf.verified)
	}
	if done, err := pf.finishedBefore(m.Finishing); done {
		return nil, err
	}
	f, err := openRegular(pf.dataPath, os.O_RDWR, true)
	if err != nil {
		return nil, err
	}
	pf.f = f
	// Bytes past the end of the file (a damaged or replaced data file) are
	// not the file's: cut them, so they are never shared.
	if st, err := f.Stat(); err == nil && st.Size() > pf.Size {
		if err := f.Truncate(pf.Size); err != nil {
			f.Close()
			return nil, fmt.Errorf("%s: longer than the file and cannot be cut: %w", pf.dataPath, err)
		}
	}
	// If the data file is shorter than what the state claims (e.g. crash
	// before flush), forget the bytes we don't actually have.
	if st, err := f.Stat(); err == nil && st.Size() < pf.Size {
		pf.done.Remove(Range{st.Size(), pf.Size})
		for p := range pf.verified {
			if !pf.done.Contains(pf.partRange(p)) {
				pf.verified[p] = false
			}
		}
	}
	for p := range pf.verified {
		if pf.verified[p] {
			continue
		}
		if pf.done.Contains(pf.partRange(p)) {
			// Complete but not verified: stopped while it was being
			// hashed (or before). Nothing would download it again.
			pf.verifyLocked(p)
			if pf.verified[p] {
				continue
			}
		}
		if pf.done.Covered(pf.partRange(p)) > 0 {
			pf.unknown[p] = true
		}
	}
	return pf, nil
}

// ErrFinished is returned by Open for a download that was finished, but
// whose state file was left (a crash or a power cut at the very end).
var ErrFinished = errors.New("already finished")

// finishedBefore reports whether the download was finished as path
// before the state file could be removed: its data file is gone, and a
// regular file of its size is at path. The state file is then removed.
// (The state file is not trusted: path is only looked at, never changed.)
func (pf *PartFile) finishedBefore(path string) (bool, error) {
	if path == "" {
		return false, nil
	}
	if _, err := os.Lstat(pf.dataPath); !errors.Is(err, os.ErrNotExist) {
		return false, nil // the data is still here: it was not moved
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != pf.Size {
		return false, nil
	}
	if err := os.Remove(pf.metaPath); err != nil {
		return true, fmt.Errorf("%s: %w as %s, but its state file stays: %v", pf.Name, ErrFinished, path, err)
	}
	return true, fmt.Errorf("%s: %w as %s; its state file is removed", pf.Name, ErrFinished, path)
}

// LoadAll opens every download state file in dir. A state file that
// cannot be opened is skipped and reported in bad, so one broken or
// malicious download cannot stop all the others (or the daemon) from
// starting. err is only set when dir itself cannot be read.
func LoadAll(dir string) (pfs []*PartFile, bad []error, err error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.part.json"))
	if err != nil {
		return nil, nil, err
	}
	var out []*PartFile
	for _, m := range matches {
		pf, err := Open(m)
		if err != nil {
			bad = append(bad, err)
			continue
		}
		out = append(out, pf)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Added.Before(out[j].Added) })
	return out, bad, nil
}

// Save writes the state file if anything changed.
//
// Flushing the data to disk can take seconds for a large file on a slow
// disk, USB stick or network folder, so it is done without pf.mu:
// meanwhile peers keep writing and the web interface keeps reading the
// download's progress. The state written is the one taken before the
// flush, so it never claims bytes that are not on the disk yet.
func (pf *PartFile) Save() error {
	pf.saveMu.Lock()
	defer pf.saveMu.Unlock()
	pf.mu.Lock()
	if !pf.dirty || pf.deleted {
		pf.mu.Unlock()
		return nil
	}
	data, err := pf.metaLocked()
	if err != nil {
		pf.mu.Unlock()
		return err
	}
	f, saves := pf.f, pf.saves
	pf.dirty = false // a write from now on makes it dirty again
	pf.mu.Unlock()

	var syncErr error
	if f != nil {
		syncErr = syncData(f)
	}

	pf.mu.Lock()
	defer pf.mu.Unlock()
	switch {
	case pf.deleted:
		return nil
	case pf.f != f || pf.saves != saves:
		// Closed, finished or saved meanwhile: that state is newer.
		return nil
	case syncErr != nil:
		pf.dirty = true
		return syncErr
	}
	if err := fsutil.WriteFile(pf.metaPath, data, 0o600); err != nil {
		pf.dirty = true
		return err
	}
	pf.saves++
	return nil
}

// saveLocked writes the state file now, flushing the data first, all
// under pf.mu (for the rare saves that must not let anything in between:
// a new download, the start of a move).
func (pf *PartFile) saveLocked() error {
	if pf.deleted {
		// A save that raced with cancelling (the periodic save, a pause)
		// would bring the cancelled download back on the next start.
		return nil
	}
	data, err := pf.metaLocked()
	if err != nil {
		return err
	}
	if pf.f != nil {
		// Data before state, so the state never claims bytes that are not
		// on the disk: if they cannot be flushed, the old state stays.
		if err := syncData(pf.f); err != nil {
			return err
		}
	}
	if err := fsutil.WriteFile(pf.metaPath, data, 0o600); err != nil {
		return err
	}
	pf.dirty = false
	pf.saves++
	return nil
}

// syncData flushes f to disk. Some network and FUSE file systems cannot
// flush at all; there the state is saved as before rather than never.
// (A variable so tests can make it slow.)
var syncData = func(f *os.File) error {
	if err := f.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, errors.ErrUnsupported) && !errors.Is(err, syscall.ENOTSUP) {
		return err
	}
	return nil
}

// metaLocked is the state file's contents.
func (pf *PartFile) metaLocked() ([]byte, error) {
	m := partMeta{
		Hash:     pf.Hash.String(),
		Name:     pf.Name,
		Size:     pf.Size,
		Added:    pf.Added,
		Verified: pf.verified,
		Done:     [][2]int64{},

		Finishing: pf.finishing,
	}
	if pf.aich.trusted && !pf.aich.off {
		m.AICH = pf.aich.root.String()
	}
	m.AICHOff = pf.aich.off
	if pf.rootKept {
		m.Root = hex.EncodeToString(pf.root[:])
	}
	for root := range pf.badRoots {
		m.BadRoots = append(m.BadRoots, hex.EncodeToString(root[:]))
	}
	m.Priority, m.Preview = pf.priority, pf.preview
	for _, h := range pf.hashSet {
		m.HashSet = append(m.HashSet, h.String())
	}
	for _, r := range pf.done {
		m.Done = append(m.Done, [2]int64{r.Start, r.End})
	}
	return json.MarshalIndent(m, "", " ")
}

// Close saves state and closes the data file.
func (pf *PartFile) Close() error {
	err := pf.Save()
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.f != nil {
		if cerr := pf.f.Close(); err == nil {
			err = cerr
		}
		pf.f = nil
	}
	return err
}

// Progress returns bytes done and total size.
func (pf *PartFile) Progress() (done, size int64) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.done.Total(), pf.Size
}

// Corrupt returns how many parts failed verification so far.
func (pf *PartFile) Corrupt() int {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.corrupt
}

// Complete reports whether every part has been verified.
func (pf *PartFile) Complete() bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.completeLocked()
}

func (pf *PartFile) completeLocked() bool {
	for _, v := range pf.verified {
		if !v {
			return false
		}
	}
	return true
}

// IsLarge reports whether 64-bit packets are needed.
func (pf *PartFile) IsLarge() bool { return pf.Size > peer.LargeFileLimit }

// badSetsWarn is after how many hash sets that do not fit we warn.
const badSetsWarn = 3

// badHashSet counts a hash set that did not fit, and returns the count.
func (pf *PartFile) badHashSet() int {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	pf.badSets++
	return pf.badSets
}

// NeedsHashSet reports whether we still need the part hashes from a peer.
func (pf *PartFile) NeedsHashSet() bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return !pf.rootIsPartHash() && pf.hashSet == nil
}

// SetHashSet installs the part hashes received from a peer after checking
// that they hash to the file's root hash.
func (pf *PartFile) SetHashSet(set []ed2k.Hash) error {
	pf.mu.Lock()
	if pf.hashSet != nil || pf.rootIsPartHash() {
		pf.mu.Unlock()
		return nil
	}
	// eD2K hash sets have size/PartSize+1 entries (the last may be the
	// hash of an empty part when the size is an exact multiple).
	if want := int(pf.Size/ed2k.PartSize) + 1; len(set) != want {
		pf.mu.Unlock()
		return fmt.Errorf("hashset has %d entries, want %d", len(set), want)
	}
	if !validHashSet(pf.Hash, pf.Size, set) {
		pf.mu.Unlock()
		return errors.New("hashset does not match file hash")
	}
	pf.hashSet = set
	pf.dirty = true
	// Verify parts that completed before we had the hash set; without the
	// lock, there may be many (see writeNew).
	jobs := pf.completedLocked(0, pf.Size)
	f := pf.f
	pf.mu.Unlock()
	pf.verifyUnlocked(f, jobs)
	return nil
}

// validHashSet reports whether set is the hash set of a file with this
// hash and size.
func validHashSet(hash ed2k.Hash, size int64, set []ed2k.Hash) bool {
	if size < ed2k.PartSize || len(set) != int(size/ed2k.PartSize)+1 {
		return false
	}
	h := md4.New()
	for _, p := range set {
		h.Write(p[:])
	}
	return bytes.Equal(h.Sum(nil), hash[:])
}

// HasNeededParts reports whether a peer with the given availability
// (nil = complete file) has anything we still need.
func (pf *PartFile) HasNeededParts(avail []bool) bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	for p, v := range pf.verified {
		if !v && (avail == nil || (p < len(avail) && avail[p])) {
			return true
		}
	}
	return false
}

// Reserve picks up to n blocks the peer can serve and we still need,
// marking them as owned by owner so other peers don't request them.
//
// Strategy: finish parts already in progress first (so they can be
// verified and shared sooner), then start fresh parts in random order to
// spread load across sources.
func (pf *PartFile) Reserve(owner string, avail []bool, n int) []Range {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.banned[owner] {
		return nil
	}
	now := time.Now()

	type cand struct {
		part int
		done int64
		rnd  int
	}
	// Blocks already requested count as progress too; otherwise a peer
	// asking for one block at a time would start a new part each time.
	inFlight := map[int]int64{}
	others := map[int]bool{} // parts where another peer holds live blocks
	for start, o := range pf.reserved {
		inFlight[int(start/ed2k.PartSize)] += peer.BlockSize
		// A stale reservation (nothing sent for reserveStale) does not
		// count: it would keep an isolated part from everybody else.
		if o != owner && !pf.staleLocked(start, o, now) {
			others[int(start/ed2k.PartSize)] = true
		}
	}
	var cands []cand
	for p, v := range pf.verified {
		if v || (avail != nil && (p >= len(avail) || !avail[p])) {
			continue
		}
		if pf.badPart[owner][p] > 1 {
			continue // this peer's copy of it is bad
		}
		if pf.aichHeldLocked(p, now) {
			continue // waiting for its AICH recovery data
		}
		if pf.heldForB3Locked(p, now) {
			continue // ed3k fills it alone, to prove its root
		}
		if pf.isolate[p] && pf.writtenByOther(p, owner) && !others[p] && time.Since(pf.lastWr[p]) > isolateAbandon {
			// Its single peer went away: start the part over, and take
			// the part's blocks from it.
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
		if pf.isolate[p] && (others[p] || pf.writtenByOther(p, owner)) {
			continue // this part goes to a single peer now
		}
		cands = append(cands, cand{p, pf.done.Covered(pf.partRange(p)) + inFlight[p], rand.IntN(1 << 30)})
	}
	last := len(pf.verified) - 1
	ends := func(p int) bool { return pf.preview && (p == 0 || p == last) }
	sort.Slice(cands, func(i, j int) bool {
		if ei, ej := ends(cands[i].part), ends(cands[j].part); ei != ej {
			return ei // preview: the first and last parts before the rest
		}
		if pf.preview {
			return cands[i].part < cands[j].part // then in order, to watch it
		}
		if cands[i].done != cands[j].done {
			return cands[i].done > cands[j].done
		}
		return cands[i].rnd < cands[j].rnd
	})

	var out []Range
	for _, c := range cands {
		pr := pf.partRange(c.part)
		for start := pr.Start; start < pr.End && len(out) < n; start += peer.BlockSize {
			blk := Range{start, min(start+peer.BlockSize, pr.End)}
			if start == pr.Start {
				pf.takeFromB3Locked(c.part)
			}
			if pf.done.Contains(blk) {
				continue
			}
			if o, taken := pf.reserved[start]; taken && (o == owner || !pf.staleLocked(start, o, now)) {
				continue
			}
			// Free, or held by a peer that sent nothing for it for too
			// long: a peer must not be able to stall a download at 99%
			// by holding its last blocks.
			pf.reserved[start] = owner
			pf.resAt[start] = now
			out = append(out, blk)
		}
		if len(out) >= n {
			break
		}
	}
	// An owner that comes back after a while (a peer reconnecting) starts
	// a fresh clock with its new blocks, like a new one; one that kept
	// sending keeps its own.
	if len(out) > 0 && now.Sub(pf.ownerAt[owner]) >= reserveStale {
		pf.ownerAt[owner] = now
	}
	return out
}

// Release returns a block reserved by owner to the pool.
func (pf *PartFile) Release(owner string, r Range) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.reserved[r.Start] == owner {
		delete(pf.reserved, r.Start)
		delete(pf.resAt, r.Start)
	}
}

// Has reports whether every byte of r has been written.
func (pf *PartFile) Has(r Range) bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.done.Contains(r)
}

// staleLocked reports whether block start, reserved for o, may be taken
// over: nothing sent for it for reserveStale, and nothing from o at all
// for as long (a slow peer still sending its first pipelined block keeps
// the later ones).
func (pf *PartFile) staleLocked(start int64, o string, now time.Time) bool {
	return now.Sub(pf.resAt[start]) >= reserveStale && now.Sub(pf.ownerAt[o]) >= reserveStale
}

// reserveStale is how long a block stays reserved for a peer that sends
// nothing for it (or too little, see progressed); then another peer may
// take it over.
const reserveStale = 3 * time.Minute

// minPeerRate (bytes per second) is the slowest a peer may send and keep
// the blocks it holds and its download connection.
const minPeerRate = 512

// credit is how much time n received bytes buy at minPeerRate.
func credit(n int) time.Duration {
	return time.Duration(n) * (time.Second / minPeerRate)
}

// progressed moves a progress clock t (a time compared with now - window
// to tell whether a peer stopped sending) forward for n bytes received
// now: by credit(n), from no earlier than now - window and never past
// now. A peer sending at least minPeerRate keeps it close to now; one
// that sends less falls behind, however often it sends. A clock not set
// yet starts at now.
func progressed(t, now time.Time, window time.Duration, n int) time.Time {
	if t.IsZero() {
		return now
	}
	if floor := now.Add(-window); t.Before(floor) {
		t = floor
	}
	if t = t.Add(credit(n)); t.After(now) {
		t = now
	}
	return t
}

// maxPiecesPerBlock is how many separate pieces of a block may be on disk.
const maxPiecesPerBlock = 16

// ErrNotReserved is returned by Write for data the sender has no right to
// write: a block that is not reserved for it (any more), or one in a part
// that is already verified. Such data is dropped; it is not a disk error.
var ErrNotReserved = errors.New("block not reserved by this peer")

// blockAt returns the download block that contains off. Blocks start at
// each part's start and are peer.BlockSize long (the last one shorter).
func (pf *PartFile) blockAt(off int64) Range {
	pr := pf.partRange(int(off / ed2k.PartSize))
	start := pr.Start + (off-pr.Start)/peer.BlockSize*peer.BlockSize
	return Range{start, min(start+peer.BlockSize, pr.End)}
}

// Owns reports whether block r is still reserved for owner. A reservation
// is dropped when its part is verified or fails verification.
func (pf *PartFile) Owns(owner string, r Range) bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.reserved[r.Start] == owner
}

// Write stores data that owner sent for off. It returns true if the write
// completed the whole file.
//
// The data must lie inside one block that is reserved for owner right now.
// Without this check a peer could keep sending a block after its part had
// failed verification and been downloaded again from others, overwriting
// a verified part with bytes of its choice.
func (pf *PartFile) Write(owner string, off int64, data []byte) (bool, error) {
	_, complete, err := pf.writeNew(owner, off, data)
	return complete, err
}

// writeNew is Write that also says how many of the bytes were new (not on
// disk yet): only those count as progress, or a peer could keep what it
// holds by sending the same bytes again and again.
//
// A part this write completes is hashed without pf.mu (9.28 MB read back
// from the disk: on a slow one, long enough to hold up the web interface
// and every other peer of this download), by this writer, before it
// returns.
func (pf *PartFile) writeNew(owner string, off int64, data []byte) (int64, bool, error) {
	pf.mu.Lock()
	fresh, jobs, err := pf.writeLocked(owner, off, data)
	if err != nil || len(jobs) == 0 {
		complete := err == nil && pf.completeLocked()
		pf.mu.Unlock()
		return fresh, complete, err
	}
	f := pf.f
	pf.mu.Unlock()
	pf.verifyUnlocked(f, jobs)
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return fresh, pf.completeLocked(), nil
}

// verifyJob is a complete part to hash, and the hash it must have.
type verifyJob struct {
	part int
	want ed2k.Hash
}

// verifyUnlocked hashes the parts of jobs (marked in pf.verifying) from f
// without pf.mu, then records each result, unless the download was closed,
// reopened or cancelled meanwhile.
func (pf *PartFile) verifyUnlocked(f *os.File, jobs []verifyJob) {
	for _, j := range jobs {
		ok := hashPart(f, pf.partRange(j.part), j.want)
		pf.mu.Lock()
		if pf.verifying[j.part] {
			delete(pf.verifying, j.part)
			if pf.f == f && !pf.deleted {
				pf.applyVerifyLocked(j.part, ok)
			}
		}
		pf.mu.Unlock()
	}
}

// writeLocked is writeNew under pf.mu: it writes, and returns the parts the
// write completed, to be hashed.
func (pf *PartFile) writeLocked(owner string, off int64, data []byte) (int64, []verifyJob, error) {
	if pf.f == nil {
		return 0, nil, errors.New("file closed")
	}
	if len(data) == 0 {
		return 0, nil, nil // nothing to write; and no sign of progress
	}
	end := off + int64(len(data))
	if off < 0 || end > pf.Size || end < off {
		return 0, nil, fmt.Errorf("write out of bounds: %d-%d", off, end)
	}
	blk := pf.blockAt(off)
	if end > blk.End || pf.reserved[blk.Start] != owner ||
		pf.verified[off/ed2k.PartSize] || pf.verifying[int(off/ed2k.PartSize)] || pf.banned[owner] {
		return 0, nil, ErrNotReserved
	}
	// Honest peers send a block in a few large pieces, nearly always in
	// order. Countless tiny scattered pieces only serve to make our
	// bookkeeping slow, so a block may be split into a few pieces only.
	if pieces := pf.done.Pieces(blk) - pf.done.Pieces(Range{off, end}) + 1; pieces > maxPiecesPerBlock {
		return 0, nil, ErrNotReserved
	}
	// Bytes checked against the BLAKE3 root stay as they are.
	for pos := off; pos < end; {
		gap := pf.b3.nextGap(Range{pos, end})
		if gap.Len() > 0 {
			if _, err := pf.f.WriteAt(data[gap.Start-off:gap.End-off], gap.Start); err != nil {
				return 0, nil, err
			}
		}
		pos = gap.End
	}
	before := pf.done.Covered(blk)
	pf.done.Add(Range{off, end})
	fresh := pf.done.Covered(blk) - before
	pf.dirty = true
	part := int(off / ed2k.PartSize)
	if pf.writers[part] == nil {
		pf.writers[part] = map[string]bool{}
	}
	pf.writers[part][owner] = true
	// What the peer holds stays its own only while it sends at least
	// minPeerRate: a trickle of bytes must not keep the last blocks of a
	// download from everybody else.
	now, n := time.Now(), int(fresh)
	pf.resAt[blk.Start] = progressed(pf.resAt[blk.Start], now, reserveStale, n)
	pf.ownerAt[owner] = progressed(pf.ownerAt[owner], now, reserveStale, n)
	if pf.isolate[part] {
		pf.lastWr[part] = progressed(pf.lastWr[part], now, isolateAbandon, n)
	}

	// Any part this write completed is to be verified.
	return fresh, pf.completedLocked(off, end), nil
}

// verifyLocked checks part p against its hash. On mismatch the part's
// data is discarded so it gets downloaded again.
func (pf *PartFile) verifyLocked(p int) {
	ok, known := pf.checkPartLocked(p)
	if !known {
		return // can't verify yet; SetHashSet will do it
	}
	pf.applyVerifyLocked(p, ok)
}

// applyVerifyLocked records whether part p matched its hash.
func (pf *PartFile) applyVerifyLocked(p int, ok bool) {
	pr := pf.partRange(p)
	if ok {
		pf.verified[p] = true
		pf.checked[p] = true
		delete(pf.isolate, p)
		pf.aichDropLocked(p)
		if pf.b3.Contains(pr) {
			pf.proveRootLocked()
		}
	} else {
		pf.done.Remove(pr)
		pf.corrupt++
		if pf.b3.Contains(pr) {
			// All of it is right under the BLAKE3 root: that root is of
			// another file, and no peer is to blame (§14.4).
			pf.dropRootLocked()
		} else {
			if pf.b3.Covered(pr) > 0 {
				// The root, or an eD2K peer: ed3k has to prove itself again
				// with a part of its own.
				pf.proven = false
				if pf.rootFails++; pf.rootFails >= maxRootFails {
					pf.dropRootLocked()
				}
			}
			pf.blameLocked(p)
			pf.aichFailedLocked(p)
		}
	}
	pf.b3.Remove(pr)
	delete(pf.b3Hold, p)
	delete(pf.writers, p)
	delete(pf.unknown, p)
	delete(pf.lastWr, p)
	pf.dirty = true
	// Drop reservations inside this part either way: verified blocks are
	// no longer needed and corrupt ones must be re-reserved.
	for start := pr.Start; start < pr.End; start += peer.BlockSize {
		delete(pf.reserved, start)
		delete(pf.resAt, start)
	}
}

// banAfter is how many parts a peer may send on its own that fail
// verification before it is banned from the download. One can be an
// accident; more is a peer that keeps the file from ever finishing.
const banAfter = 2

// blameLocked handles part p failing verification. If one peer sent all
// of it, that is a strike against it; at banAfter strikes it gets no more
// blocks of this download (each bad block costs a whole 9.28 MB part, so
// such a peer could otherwise keep the file from ever completing). If
// several peers sent it, the culprit is unknown, so the part is
// downloaded again from a single peer, which settles it.
func (pf *PartFile) blameLocked(p int) {
	w := pf.writers[p]
	if len(w) == 1 && !pf.unknown[p] {
		for owner := range w {
			// A first failure may be an accident: it may send the part
			// again. Failing the same part twice means its copy is bad: it
			// is not asked for that part any more. Only bad data in
			// several different parts gets it banned, so a lone honest
			// source with one damaged part keeps serving the rest.
			if pf.badPart[owner] == nil {
				pf.badPart[owner] = map[int]int{}
			}
			pf.badPart[owner][p]++
			if pf.badPart[owner][p] > 1 {
				return
			}
			pf.strikes[owner]++
			if pf.strikes[owner] < banAfter {
				return
			}
			pf.banned[owner] = true
			for start, o := range pf.reserved {
				if o == owner {
					delete(pf.reserved, start)
					delete(pf.resAt, start)
				}
			}
			// What else it sent is just as suspect: download those parts
			// again (from the start, so nobody waits for it either).
			for q, ws := range pf.writers {
				if ws[owner] && !pf.verified[q] {
					pf.done.Remove(pf.partRange(q))
					pf.b3.Remove(pf.partRange(q))
					delete(pf.writers, q)
					delete(pf.lastWr, q)
					pf.dirty = true
				}
			}
		}
		return
	}
	pf.isolate[p] = true
}

// isolateAbandon is how long a part being downloaded from a single peer
// waits for that peer before it is started over with another.
const isolateAbandon = 2 * time.Minute

// writtenByOther reports whether someone other than owner wrote data of
// part p in the current attempt (or it has data from before a restart).
func (pf *PartFile) writtenByOther(p int, owner string) bool {
	if pf.unknown[p] {
		return true
	}
	for o := range pf.writers[p] {
		if o != owner {
			return true
		}
	}
	return false
}

// Banned reports whether owner sent this download banAfter parts that
// failed verification on their own; it gets no more blocks of it.
func (pf *PartFile) Banned(owner string) bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.banned[owner]
}

// BanIdentities bans, besides the owner key, other ways of naming the
// same peer (its IP address, its user hash): otherwise it could come
// back from another port, or with another LowID, and send bad data again.
func (pf *PartFile) BanIdentities(ids ...string) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	for _, id := range ids {
		if id != "" {
			pf.banned[id] = true
		}
	}
}

// BannedAny reports whether any of ids is banned from this download.
func (pf *PartFile) BannedAny(ids ...string) bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	for _, id := range ids {
		if id != "" && pf.banned[id] {
			return true
		}
	}
	return false
}

// rootIsPartHash reports whether the file hash is the hash of its only
// part. That holds only below PartSize: a file of exactly PartSize bytes
// has a two-entry hash set (its part and an empty one) and its file hash
// is computed over both, so its part is checked against the hash set.
func (pf *PartFile) rootIsPartHash() bool { return pf.Size < ed2k.PartSize }

// checkPartLocked hashes part p from disk and compares it with the
// expected hash. known is false while the hash set is still missing.
func (pf *PartFile) checkPartLocked(p int) (ok, known bool) {
	want, known := pf.wantLocked(p)
	if !known {
		return false, false
	}
	return hashMatches(pf.f, pf.partRange(p), want), true
}

// wantLocked returns the expected hash of part p; false while the hash
// set is still missing.
func (pf *PartFile) wantLocked(p int) (ed2k.Hash, bool) {
	switch {
	case pf.rootIsPartHash():
		return pf.Hash, true
	case pf.hashSet != nil:
		return pf.hashSet[p], true
	}
	return ed2k.Hash{}, false
}

// hashPart is hashMatches for parts hashed without pf.mu (a variable so
// tests can make it slow).
var hashPart = hashMatches

// hashMatches hashes r of f and compares it with want.
func hashMatches(f *os.File, r Range, want ed2k.Hash) bool {
	h := md4.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, r.Start, r.Len())); err != nil {
		return false
	}
	return bytes.Equal(h.Sum(nil), want[:])
}

// recheck hashes every part again before the file is handed over, so
// nothing written after a part was verified can slip through. Parts that
// no longer match are marked for download again.
//
// The hashing (a minute or more for a large file) runs without holding
// pf.mu, so everything asking this download for its state (the web
// interface, the scheduler) keeps working meanwhile. Nothing can write
// into a complete file: every part is verified, and Write refuses those.
func (pf *PartFile) recheck() error {
	pf.mu.Lock()
	f := pf.f
	if f == nil {
		pf.mu.Unlock()
		return errors.New("file closed")
	}
	if !pf.completeLocked() {
		pf.mu.Unlock()
		return errors.New("file not complete")
	}
	want := make([]ed2k.Hash, len(pf.verified))
	for p := range want {
		var known bool
		if want[p], known = pf.wantLocked(p); !known {
			pf.mu.Unlock()
			return errors.New("part hashes not known")
		}
	}
	pf.mu.Unlock()

	good := make([]bool, len(want))
	for p := range want {
		good[p] = hashMatches(f, pf.partRange(p), want[p])
	}

	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.f != f {
		return errors.New("file closed during the final check")
	}
	bad := 0
	for p := range pf.verified {
		if !good[p] {
			pf.verified[p] = false
			pf.checked[p] = false
			pf.done.Remove(pf.partRange(p))
			pf.corrupt++
			pf.dirty = true
			bad++
		}
	}
	if bad > 0 {
		return fmt.Errorf("final check: %d part(s) changed after verification; downloading them again", bad)
	}
	return nil
}

// Finish moves a completed file into dir and removes the state file.
// It returns the final path.
func (pf *PartFile) Finish(dir string) (string, error) {
	if err := pf.recheck(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	pf.mu.Lock()
	var checked os.FileInfo
	if pf.f != nil {
		checked, _ = pf.f.Stat()
	}
	pf.mu.Unlock()
	if err := pf.Close(); err != nil {
		// The state could not be saved (a full disk): the download stays
		// open as it was, to be finished later.
		if pf.f == nil {
			if rerr := pf.reopen(); rerr != nil {
				return "", fmt.Errorf("%w (and reopening it: %v)", err, rerr)
			}
		}
		return "", err
	}
	// What is moved must be the file just checked, not something put in
	// its place under the same name.
	if now, err := os.Lstat(pf.dataPath); err != nil || checked == nil || !now.Mode().IsRegular() || !os.SameFile(checked, now) {
		if rerr := pf.reopen(); rerr != nil {
			return "", fmt.Errorf("%s: %w", pf.dataPath, errNotRegular)
		}
		return "", fmt.Errorf("%s changed on disk; not finishing it", pf.dataPath)
	}
	dst, err := ReserveName(filepath.Join(dir, SanitizeName(pf.Name)))
	if err != nil {
		if rerr := pf.reopen(); rerr != nil {
			return "", fmt.Errorf("%w (and reopening it: %v)", err, rerr)
		}
		return "", err
	}
	// Where it goes is saved first: a crash between moving it and
	// removing the state would otherwise download it all again.
	pf.mu.Lock()
	pf.finishing = dst
	err = pf.saveLocked()
	pf.mu.Unlock()
	if err != nil {
		os.Remove(dst) // the reserved, still empty name
		if rerr := pf.reopen(); rerr != nil {
			return "", fmt.Errorf("%w (and reopening it: %v)", err, rerr)
		}
		return "", err
	}
	if testBeforeMove != nil {
		testBeforeMove(pf.metaPath, dst)
	}
	if err := os.Rename(pf.dataPath, dst); err != nil {
		// Different volume: copy instead.
		if err := copyFile(pf.dataPath, dst); err != nil {
			os.Remove(dst) // the reserved, still empty name
			// Leave the download as it was, so finishing can be retried.
			if rerr := pf.reopen(); rerr != nil {
				return "", fmt.Errorf("%w (and reopening it: %v)", err, rerr)
			}
			return "", err
		}
		os.Remove(pf.dataPath)
	}
	os.Remove(pf.metaPath)
	return dst, nil
}

// testBeforeMove, when set by a test, runs in Finish right before the
// file is moved.
var testBeforeMove func(metaPath, dst string)

// reopen opens the data file again after a failed Finish.
func (pf *PartFile) reopen() error {
	pf.mu.Lock()
	if pf.finishing != "" {
		pf.finishing, pf.dirty = "", true // not moved after all
	}
	pf.mu.Unlock()
	f, err := openRegular(pf.dataPath, os.O_RDWR, false)
	if err != nil {
		return err
	}
	pf.mu.Lock()
	pf.f = f
	pf.mu.Unlock()
	return nil
}

// Delete removes the download's files from disk.
func (pf *PartFile) Delete() error {
	pf.mu.Lock()
	pf.deleted = true
	pf.dirty = false
	if pf.f != nil {
		pf.f.Close()
		pf.f = nil
	}
	pf.mu.Unlock()
	err1 := os.Remove(pf.dataPath)
	err2 := os.Remove(pf.metaPath)
	if err1 != nil && !os.IsNotExist(err1) {
		return err1
	}
	if err2 != nil && !os.IsNotExist(err2) {
		return err2
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := openRegular(src, os.O_RDONLY, false)
	if err != nil {
		return err
	}
	defer in.Close()
	// Copy under a temporary name and rename at the end, so dst never
	// exists half-written (a crash or a full disk midway leaves only the
	// temporary file, which is never shared). The temporary name is random
	// and created exclusively, so nothing planted there is written through.
	out, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*.mymule-tmp")
	if err != nil {
		return err
	}
	tmp := out.Name()
	if err := out.Chmod(0o644); err != nil && runtime.GOOS != "windows" {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// maxNameBytes keeps final file names under the 255-byte limit of most
// file systems, with room for " (2)" and the like. Longer names made the
// final move fail and left the download stuck at 100%.
const maxNameBytes = 200

// SanitizeName makes a peer-supplied file name safe to use on any OS:
// no path, no characters Windows forbids, no control or invisible format
// characters (a right-to-left override can disguise "x<U+202E>vkm.exe" as
// "xexe.mkv"), no Windows device names, a length every file system takes,
// and no file types Windows Explorer acts on just by showing the folder.
func SanitizeName(name string) string {
	name = path.Base(strings.ReplaceAll(name, "\\", "/"))
	var b strings.Builder
	for _, r := range name {
		switch {
		case r < 32 || strings.ContainsRune(`<>:"/\|?*`, r):
			b.WriteRune('_')
		case (r >= 0x7F && r <= 0x9F) || unicode.Is(unicode.Cf, r):
			// invisible: dropped
		default:
			b.WriteRune(r)
		}
	}
	// No dots or spaces (of any kind) at the end: Windows drops them, so
	// the file would not get the name it was given.
	s := strings.TrimLeftFunc(strings.TrimRightFunc(b.String(), dotOrSpace), unicode.IsSpace)
	if s == "" || s == "." || s == ".." {
		s = "download"
	}
	if len(s) > maxNameBytes {
		ext := filepath.Ext(s)
		if len(ext) > 16 {
			ext = ""
		}
		s = strings.TrimRightFunc(netutil.Truncate(strings.TrimSuffix(s, ext), maxNameBytes-len(ext)), dotOrSpace) + ext
	}
	// Windows reserved device names (with any extension).
	switch strings.ToUpper(strings.TrimRight(strings.SplitN(s, ".", 2)[0], " ")) {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
		"COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³",
		"LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³":
		s = "_" + s
	}
	// Files Explorer reads when it merely lists a folder: they can make
	// Windows connect to another machine and send the user's credentials.
	lower := strings.ToLower(s)
	switch filepath.Ext(lower) {
	case ".url", ".scf", ".lnk", ".library-ms", ".searchconnector-ms":
		s += "_"
	}
	if lower == "desktop.ini" {
		s = "_" + s
	}
	return s
}

func dotOrSpace(r rune) bool { return r == '.' || unicode.IsSpace(r) }

// ReserveName claims a free name for a new file: p, or p with " (1)",
// " (2)"... added. It creates the file, empty, with O_EXCL, so two
// downloads finishing at once with the same name cannot both get it (a
// check followed by a rename could); the caller then renames over it.
func ReserveName(p string) (string, error) {
	ext := filepath.Ext(p)
	base := strings.TrimSuffix(p, ext)
	cand := p
	for i := 1; i < 10000; i++ {
		f, err := os.OpenFile(cand, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err == nil {
			f.Close()
			return cand, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err // a real problem (name too long, no permission)
		}
		cand = fmt.Sprintf("%s (%d)%s", base, i, ext)
	}
	return "", fmt.Errorf("too many files named %s", filepath.Base(p))
}

// VerifiedParts returns which parts have passed hash verification.
func (pf *PartFile) VerifiedParts() []bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return append([]bool(nil), pf.verified...)
}

// VerifiedCount returns how many parts have passed verification.
func (pf *PartFile) VerifiedCount() int {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	n := 0
	for _, v := range pf.verified {
		if v {
			n++
		}
	}
	return n
}

// HashSet returns a copy of the part hashes (nil if not known yet).
func (pf *PartFile) HashSet() []ed2k.Hash {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return append([]ed2k.Hash(nil), pf.hashSet...)
}

// ReadVerified reads data that lies entirely within verified parts, so we
// never upload unchecked (possibly corrupt) data to other peers.
//
// A part verified per the state file only is hashed once before it is
// served, so a planted or damaged state file cannot make us upload data
// that does not match the hash; that hashing is done without pf.mu (see
// writeNew). Nothing is written into a verified part meanwhile.
func (pf *PartFile) ReadVerified(p []byte, off int64) (int, error) {
	unavailable := errors.New("range not available")
	end := off + int64(len(p))
	pf.mu.Lock()
	if pf.f == nil || off < 0 || end > pf.Size || len(p) == 0 {
		pf.mu.Unlock()
		return 0, unavailable
	}
	var jobs []verifyJob
	for part := int(off / ed2k.PartSize); part <= int((end-1)/ed2k.PartSize); part++ {
		if !pf.verified[part] {
			pf.mu.Unlock()
			return 0, unavailable
		}
		if !pf.checked[part] {
			want, known := pf.wantLocked(part)
			if !known {
				pf.mu.Unlock()
				return 0, unavailable
			}
			jobs = append(jobs, verifyJob{part, want})
		}
	}
	f := pf.f
	pf.mu.Unlock()
	for _, j := range jobs {
		ok := hashPart(f, pf.partRange(j.part), j.want)
		pf.mu.Lock()
		if pf.f != f || pf.deleted || !pf.verified[j.part] {
			pf.mu.Unlock()
			return 0, unavailable
		}
		if !ok {
			pf.verified[j.part] = false
			pf.done.Remove(pf.partRange(j.part))
			pf.corrupt++
			pf.dirty = true
			pf.mu.Unlock()
			return 0, unavailable
		}
		pf.checked[j.part] = true
		pf.mu.Unlock()
	}
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.f != f {
		return 0, unavailable
	}
	for part := int(off / ed2k.PartSize); part <= int((end-1)/ed2k.PartSize); part++ {
		if !pf.verified[part] || !pf.checked[part] {
			return 0, unavailable
		}
	}
	return pf.f.ReadAt(p, off)
}

// Download priorities.
const (
	Low    = -1
	Normal = 0
	High   = 1
)

// Priority returns the download's priority (Low, Normal or High).
func (pf *PartFile) Priority() int {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.priority
}

// SetPriority sets the download's priority.
func (pf *PartFile) SetPriority(p int) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	pf.priority, pf.dirty = min(max(p, Low), High), true
}

// Preview reports whether the first and last parts go first, then the
// rest in order.
func (pf *PartFile) Preview() bool {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.preview
}

// SetPreview makes the first and last parts go first, then the rest in
// order (or not).
func (pf *PartFile) SetPreview(on bool) {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	pf.preview, pf.dirty = on, true
}
