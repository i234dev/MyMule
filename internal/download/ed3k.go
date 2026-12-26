package download

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"mymule/internal/ed2k"
	"mymule/internal/safe"
)

// An ED3KFile is a download as ed3k fills it: the staging file of
// ed3k/transfer (see sidedata.go). WriteAt takes only data checked against
// Root, and ReadAt gives what ed3k brought or eD2K verified.
type ED3KFile struct {
	m    *Manager
	f    *File
	side *side
	Hash ed2k.Hash
	Root [32]byte
	Name string
	Size int64
}

func (e *ED3KFile) ReadAt(p []byte, off int64) (int, error) { return e.f.pf.readSide(e.side, p, off) }

// Unchecked reads what eD2K peers sent that no hash was checked of yet: a
// block that matches Root need not be fetched again.
func (e *ED3KFile) Unchecked() io.ReaderAt { return unchecked{e.f.pf} }

type unchecked struct{ pf *PartFile }

func (u unchecked) ReadAt(p []byte, off int64) (int, error) {
	u.pf.mu.Lock()
	defer u.pf.mu.Unlock()
	if u.pf.f == nil || off < 0 || len(p) == 0 || !u.pf.done.Contains(Range{off, off + int64(len(p))}) {
		return 0, errNotHere
	}
	return u.pf.f.ReadAt(p, off)
}

// WriteAt stores a checked block and finishes the download when it was the
// last one.
func (e *ED3KFile) WriteAt(p []byte, off int64) (int, error) {
	if e.m.diskLow.Load() {
		return 0, errors.New("disk nearly full")
	}
	fresh, err := e.f.pf.writeSide(e.side, p, off)
	e.f.bytes.Add(fresh)
	e.m.received.Add(fresh)
	if err != nil {
		return 0, err
	}
	if e.f.pf.Complete() {
		e.m.finishED3K(e.f)
	}
	return len(p), nil
}

// finishED3K finishes a complete download, unless MyMule is stopping: it is then
// finished at the next start.
func (m *Manager) finishED3K(f *File) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closing {
		m.goFinish(f)
	}
}

// hashSetCame checks what ed3k brought of download h before a peer gave the
// hash set.
func (m *Manager) hashSetCame(h ed2k.Hash) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[h]
	if f == nil || m.closing || len(f.pf.SideRoots()) == 0 {
		return
	}
	m.wg.Go(func() {
		safe.Catch(m.cfg.Log, "checking ed3k data", func() {
			stop := func() bool {
				m.mu.Lock()
				defer m.mu.Unlock()
				return m.closing || f.paused
			}
			if f.pf.settleSides(stop) {
				m.finishED3K(f)
			}
		})
	})
}

// Proven reports whether a part from Root had the eD2K hash too.
func (e *ED3KFile) Proven() bool {
	e.f.pf.mu.Lock()
	defer e.f.pf.mu.Unlock()
	return e.side.good
}

// Bad reports that Root was found to be another file's.
func (e *ED3KFile) Bad() bool { return e.f.pf.BadRoot(e.Root) }

// Complete checks the parts that are whole, and finishes the download if that is
// all of it. It may read the whole file.
func (e *ED3KFile) Complete(ctx context.Context) error {
	err := e.f.pf.completeSide(ctx, e.side)
	if e.f.pf.Complete() {
		e.m.finishED3K(e.f)
	}
	return err
}

// ED3KWant is a download that ed3k may help with.
type ED3KWant struct {
	Hash     ed2k.Hash
	Roots    [][32]byte // known so far: of its link, and those there is data of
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
		roots := f.pf.SideRoots()
		if root, ok := f.pf.Root(); ok && !slices.Contains(roots, root) {
			roots = append([][32]byte{root}, roots...)
		}
		out = append(out, ED3KWant{Hash: f.pf.Hash, Roots: roots, Name: f.pf.Name, Size: f.pf.Size, Priority: f.pf.Priority()})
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
	if !ok {
		return nil
	}
	s := f.pf.openSide(root)
	if s == nil {
		return nil
	}
	f.ed3k.Store(true)
	return &ED3KFile{m: m, f: f, side: s, Hash: h, Root: root, Name: f.pf.Name, Size: f.pf.Size}
}

// Close ends the use of the download by ed3k.
func (e *ED3KFile) Close() {
	e.f.ed3k.Store(false)
	e.f.pf.closeSide(e.side)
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
