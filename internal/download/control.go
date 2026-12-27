package download

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mymule/internal/ed2k"
	"mymule/internal/kad"
	"mymule/internal/portmap"
	"mymule/internal/safe"
	"mymule/internal/server"
	"mymule/internal/share"
	"mymule/internal/stats"
	"mymule/internal/upload"
)

// Runtime control used by the daemon API: adding, pausing, cancelling
// downloads and searching through the manager's server connection.

var (
	ErrExists      = errors.New("already downloading this file")
	ErrNotFound    = errors.New("no download matches")
	ErrNoServer    = errors.New("not connected to a server")
	ErrAmbiguous   = errors.New("several downloads match; be more specific")
	ErrNoTempDir   = errors.New("manager has no temp dir configured")
	ErrBadSource   = errors.New("invalid source address (want ip:port)")
	ErrBlocked     = errors.New("the IP filter blocks this address")
	ErrSelfSource  = errors.New("that address is this MyMule")
	ErrFinishedYet = errors.New("download already finished")
)

// AddLink starts downloading link. Optional sources ("ip:port") are added
// right away, e.g. a machine on the local network known to have the file.
func (m *Manager) AddLink(link ed2k.Link, sources ...string) error {
	if m.cfg.TempDir == "" {
		return ErrNoTempDir
	}
	m.mu.Lock()
	_, exists := m.files[link.Hash]
	m.mu.Unlock()
	if !exists {
		pf, err := create(m.cfg.TempDir, link, !m.cfg.SkipFreeSpaceCheck)
		if err != nil {
			return err
		}
		m.Add(pf)
		m.cfg.Log("added %s", link.Name)
	} else if len(sources) == 0 {
		return ErrExists
	}
	for _, s := range sources {
		if err := m.AddSource(link.Hash, s); err != nil {
			return err
		}
	}
	return nil
}

// AddSource adds a peer address as a source for a download.
func (m *Manager) AddSource(h ed2k.Hash, addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return ErrBadSource
	}
	ip := net.ParseIP(host).To4()
	port, err := strconv.ParseUint(portStr, 10, 16)
	if ip == nil || err != nil || port == 0 {
		return ErrBadSource
	}
	if m.blocked(ip) {
		return ErrBlocked
	}
	self := m.identIP()
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[h]
	if f == nil {
		return ErrNotFound
	}
	if m.isSelfLocked(server.Source{ID: server.IPToU32(ip), Port: uint16(port)}, self) {
		return ErrSelfSource
	}
	key := net.JoinHostPort(ip.String(), portStr)
	if _, ok := f.sources[key]; !ok {
		f.sources[key] = &Source{key: key, IP: ip, Port: uint16(port), file: f, NextAsk: time.Now()}
	}
	return nil
}

// Find resolves a user query (hash prefix or part of the name) to exactly
// one download.
func (m *Manager) Find(query string) (ed2k.Hash, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return ed2k.Hash{}, ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var matches []ed2k.Hash
	for h, f := range m.files {
		if strings.HasPrefix(strings.ToLower(h.String()), q) {
			return h, nil // hash prefixes win outright
		}
		if strings.Contains(strings.ToLower(f.pf.Name), q) {
			matches = append(matches, h)
		}
	}
	switch len(matches) {
	case 0:
		return ed2k.Hash{}, fmt.Errorf("%w %q", ErrNotFound, query)
	case 1:
		return matches[0], nil
	}
	return ed2k.Hash{}, fmt.Errorf("%w (%d match %q)", ErrAmbiguous, len(matches), query)
}

// SetPaused pauses or resumes a download. Pausing drops its peer
// connections; queue positions are lost, as in eMule.
func (m *Manager) SetPaused(h ed2k.Hash, paused bool) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[h]
	if f == nil {
		return "", ErrNotFound
	}
	if f.finished {
		return f.pf.Name, ErrFinishedYet
	}
	f.paused = paused
	if paused {
		m.closeFileConnsLocked(f)
		go f.pf.Save()
	} else {
		now := time.Now()
		for _, s := range f.sources {
			if s.State != StateNoFile {
				s.NextAsk = now
			}
		}
		f.lastSrcReq = time.Time{}
	}
	return f.pf.Name, nil
}

// SetPriority sets a download's priority (Low, Normal or High): when
// there are more sources than connections, those of downloads with a
// higher priority are asked first.
func (m *Manager) SetPriority(h ed2k.Hash, p int) (string, error) {
	if p < Low || p > High {
		return "", fmt.Errorf("priority must be %d, %d or %d", Low, Normal, High)
	}
	m.mu.Lock()
	f := m.files[h]
	if f == nil {
		m.mu.Unlock()
		return "", ErrNotFound
	}
	if f.finished {
		m.mu.Unlock()
		return f.pf.Name, ErrFinishedYet
	}
	f.priority = p
	m.mu.Unlock()
	f.pf.SetPriority(p)
	return f.pf.Name, nil
}

// SetPreview makes a download take its first and last parts first, then
// the rest in order, so that a video can be watched while it downloads
// (or not).
func (m *Manager) SetPreview(h ed2k.Hash, on bool) (string, error) {
	m.mu.Lock()
	f := m.files[h]
	m.mu.Unlock()
	if f == nil {
		return "", ErrNotFound
	}
	f.pf.SetPreview(on)
	return f.pf.Name, nil
}

// byPriorityLocked lists the downloads, higher priorities first, in a
// random order within each (so none is always served last).
func (m *Manager) byPriorityLocked() []*File {
	out := make([]*File, 0, len(m.files))
	for _, f := range m.files {
		out = append(out, f)
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	sort.SliceStable(out, func(i, j int) bool { return out[i].priority > out[j].priority })
	return out
}

// Cancel stops a download and deletes its data. Finished downloads are
// only removed from the list (the completed file is kept).
func (m *Manager) Cancel(h ed2k.Hash) (string, error) {
	m.mu.Lock()
	f := m.files[h]
	if f == nil {
		m.mu.Unlock()
		return "", ErrNotFound
	}
	delete(m.files, h)
	finished := f.finished
	m.closeFileConnsLocked(f)
	m.mu.Unlock()
	if m.cfg.Library != nil && !finished {
		m.cfg.Library.SetPartial(h, nil)
	}
	if finished {
		return f.pf.Name, nil
	}
	return f.pf.Name, f.pf.Delete()
}

// Has reports whether h is in the download list, and whether it finished.
func (m *Manager) Has(h ed2k.Hash) (present, finished bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[h]
	if f == nil {
		return false, false
	}
	return true, f.finished
}

// FreeSpace returns the space left on the disk of dir, if it can tell.
func FreeSpace(dir string) (uint64, bool) { return freeSpace(dir) }

// ErrNoKad is returned for what needs Kad when it is off.
var ErrNoKad = errors.New("Kad is off")

// FileNotes asks Kad for what users say about a file (its comments and
// ratings), for at most wait.
func (m *Manager) FileNotes(ctx context.Context, h ed2k.Hash, size uint64, wait time.Duration) ([]kad.Note, error) {
	if m.cfg.KadNotes == nil {
		return nil, ErrNoKad
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var mu sync.Mutex
	var out []kad.Note
	err := m.cfg.KadNotes(ctx, h, size, func(n kad.Note) {
		mu.Lock()
		out = append(out, n)
		mu.Unlock()
	})
	mu.Lock()
	defer mu.Unlock()
	return out, err
}

// PublishNote publishes our rating and comment of a file in Kad.
func (m *Manager) PublishNote(h ed2k.Hash, size uint64, name string, rating int, comment string) error {
	if m.cfg.KadPublishNote == nil {
		return ErrNoKad
	}
	return m.cfg.KadPublishNote(h, size, name, rating, comment)
}

// SetFinishedPath records that a completed file was moved (e.g. renamed
// into a movie library), so the status shows where it is now.
func (m *Manager) SetFinishedPath(h ed2k.Hash, path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f, ok := m.files[h]; ok && f.finished {
		f.path = path
	}
}

// ClearFinished removes completed downloads from the list.
func (m *Manager) ClearFinished() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for h, f := range m.files {
		if f.finished {
			delete(m.files, h)
			n++
		}
	}
	return n
}

// Search runs a keyword search on the current server.
func (m *Manager) Search(ctx context.Context, q server.Query, morePages int) ([]server.Result, error) {
	m.mu.Lock()
	c := m.srv
	m.mu.Unlock()
	if c == nil {
		// Kad and ed3k need no server.
		results, _, err := m.SearchGlobal(ctx, q, serverlessWait)
		return results, err
	}
	results, more, err := c.Search(ctx, q)
	if err != nil {
		return nil, err
	}
	for i := 0; i < morePages && more; i++ {
		var page []server.Result
		page, more, err = c.QueryMore(ctx)
		if err != nil {
			break
		}
		results = append(results, page...)
	}
	return results, nil
}

// Limits for merging global search results. Results come from servers
// (and before, from anyone who knew our UDP port); without them a single
// server could repeat a fake result to inflate its source count, or claim
// billions of sources, and rank it first - for the user and for the *arr
// apps that pick automatically.
const (
	maxReportedSources = 50000 // what one server may claim for one file
	maxGlobalResults   = 2000  // distinct files kept from one search
)

// connectedGrace is how long a global search still waits for the
// connected server once the other servers have had their time (a
// variable so tests can shorten it).
var connectedGrace = 3 * time.Second

// serverlessWait is how long Search asks everybody else for when no server is
// connected.
const serverlessWait = 5 * time.Second

// silentAfter is how many searches in a row the connected server may
// leave unanswered before Config.OnSilentServer is told.
const silentAfter = 3

// SearchGlobal runs a search on the connected server (TCP) and on every
// known server over UDP, merging results by hash. Source counts from
// different servers are added up, as eMule does for global searches; each
// server counts once per file, whatever it repeats.
//
// Both run at the same time. The connected server used to be asked first
// and alone: when it stopped answering searches (servers do, under load
// or to limit busy clients) the whole time went on waiting for it and the
// other servers were never asked, so the search came back empty. Now,
// once the other servers have had their time, the connected one gets
// connectedGrace more at most.
// kadSearchWait is how long a global search waits for Kad results: most
// arrive within seconds, and the rest of a Kad search (up to 45 s) adds
// little.
const kadSearchWait = 15 * time.Second

func (m *Manager) SearchGlobal(ctx context.Context, q server.Query, wait time.Duration) ([]server.Result, int, error) {
	var mg resultMerger

	m.mu.Lock()
	c := m.srv
	m.mu.Unlock()
	useUDP := m.udp != nil && m.cfg.Servers != nil
	if c == nil && !useUDP && m.cfg.KadSearch == nil && m.cfg.ED3KSearch == nil {
		return nil, 0, ErrNoServer
	}

	// Kad and ed3k, alongside the servers.
	kctx, cancelKad := context.WithTimeout(ctx, kadSearchWait)
	defer cancelKad()
	var others sync.WaitGroup
	kadDone := make(chan struct{})
	for name, search := range map[string]func(context.Context, server.Query, func(server.Result)) error{"kad": m.cfg.KadSearch, "ed3k": m.cfg.ED3KSearch} {
		if search == nil {
			continue
		}
		others.Go(func() {
			safe.Catch(m.cfg.Log, name+" search", func() {
				search(kctx, q, func(r server.Result) {
					// From other users: an absurd size would make a
					// download allocate too much.
					if r.Size <= uint64(ed2k.MaxFileSize) && ed2k.ValidSize(int64(r.Size)) && r.Name != "" {
						mg.add(name, r)
					}
				})
			})
		})
	}
	go func() { others.Wait(); close(kadDone) }()
	defer func() { <-kadDone }()

	tcpDone := make(chan struct{})
	tctx, cancelTCP := context.WithCancel(ctx)
	defer cancelTCP()
	answered := false
	if c != nil {
		go func() {
			defer close(tcpDone)
			if res, err := m.Search(tctx, q, 0); err == nil {
				answered = true
				for _, r := range res {
					mg.add(c.Info().IP.String(), r)
				}
			}
		}()
	} else {
		close(tcpDone)
	}

	if useUDP {
		var others []server.Info
		for _, s := range m.servers() {
			if c == nil || s.Addr() != c.Info().Addr() {
				others = append(others, s)
			}
		}
		m.udp.Search(ctx, others, q, wait, func(from *net.UDPAddr, r server.Result) {
			// By IP: some servers answer from more than one port.
			mg.add(from.IP.String(), r)
		})
		select {
		case <-tcpDone:
		case <-time.After(connectedGrace):
		case <-ctx.Done():
		}
		cancelTCP()
	}
	<-tcpDone // returns at once after cancelTCP; without UDP, waits as before
	if c != nil && ctx.Err() == nil {
		m.noteSearchAnswer(c, answered)
	}
	<-kadDone

	out, nServers := mg.results()
	return out, nServers, nil
}

// noteSearchAnswer counts searches the connected server c left without
// answer, and reports it once when it reaches silentAfter in a row.
func (m *Manager) noteSearchAnswer(c *server.Conn, answered bool) {
	m.mu.Lock()
	if m.srv != c {
		m.mu.Unlock()
		return
	}
	if answered {
		m.searchMisses = 0
		m.mu.Unlock()
		return
	}
	m.searchMisses++
	report := m.searchMisses >= silentAfter && !m.silentReported
	if report {
		m.silentReported = true
	}
	m.mu.Unlock()
	if report && m.cfg.OnSilentServer != nil {
		go m.cfg.OnSilentServer(c.Info().Addr())
	}
}

// resultMerger merges search results from several servers (see the
// limits above). It is safe for concurrent use.
type resultMerger struct {
	mu      sync.Mutex
	byHash  map[ed2k.Hash]*server.Result
	order   []ed2k.Hash
	servers map[string]bool
	counted map[string]bool // server IP + hash already added
}

// add merges result r reported by the server at fromIP.
func (mg *resultMerger) add(fromIP string, r server.Result) {
	mg.mu.Lock()
	defer mg.mu.Unlock()
	if mg.byHash == nil {
		mg.byHash, mg.servers, mg.counted = map[ed2k.Hash]*server.Result{}, map[string]bool{}, map[string]bool{}
	}
	mg.servers[fromIP] = true
	key := fromIP + "|" + r.Hash.String()
	if mg.counted[key] {
		return
	}
	r.Sources = min(r.Sources, maxReportedSources)
	r.CompleteSources = min(r.CompleteSources, r.Sources)
	if have, ok := mg.byHash[r.Hash]; ok {
		mg.counted[key] = true
		have.Sources = satAdd(have.Sources, r.Sources)
		have.CompleteSources = satAdd(have.CompleteSources, r.CompleteSources)
		return
	}
	if len(mg.order) >= maxGlobalResults {
		return
	}
	mg.counted[key] = true
	cp := r
	mg.byHash[r.Hash] = &cp
	mg.order = append(mg.order, r.Hash)
}

// results returns the merged results in arrival order and how many
// servers answered.
func (mg *resultMerger) results() ([]server.Result, int) {
	mg.mu.Lock()
	defer mg.mu.Unlock()
	out := make([]server.Result, 0, len(mg.order))
	for _, h := range mg.order {
		out = append(out, *mg.byHash[h])
	}
	n := len(mg.servers)
	for _, network := range []string{"kad", "ed3k"} {
		if mg.servers[network] {
			n-- // not a server
		}
	}
	return out, n
}

// satAdd adds without wrapping around.
func satAdd(a, b uint32) uint32 {
	if a > ^uint32(0)-b {
		return ^uint32(0)
	}
	return a + b
}

// KadProblem says why Kad is not running although it is on ("" = none).
func (m *Manager) KadProblem() string { return m.cfg.KadProblem }

// KadStatus returns Kad's state, or nil when Kad is off.
func (m *Manager) KadStatus() *kad.Status {
	if m.cfg.KadStatus == nil {
		return nil
	}
	st := m.cfg.KadStatus()
	return &st
}

// ListenPortWanted is the TCP port configured for peers (0 = none),
// whether or not listening on it worked.
func (m *Manager) ListenPortWanted() uint16 { return m.cfg.Port }

// ListenPort returns the TCP port we accept peers on (0 = none).
func (m *Manager) ListenPort() uint16 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.port
}

// PublicIP returns our public IP as the connected server sees it (HighID
// only), or the zero address.
func (m *Manager) PublicIP() netip.Addr {
	m.mu.Lock()
	srv := m.srv
	m.mu.Unlock()
	if srv == nil {
		return netip.Addr{}
	}
	st := srv.Status() // once: HighID and the ID must go together
	if !st.HighID {
		return netip.Addr{}
	}
	a, _ := netip.AddrFromSlice(server.IPFromU32(st.ClientID).To4())
	if !kad.GoodAddr(a, 1) {
		return netip.Addr{} // a private or reserved "public" IP is no IP
	}
	return a
}

// SharingStatus returns the upload and shared-library state, if sharing
// is enabled.
// Received is how many bytes of file data peers have sent us since start.
func (m *Manager) Received() int64 { return m.received.Load() }

// Router returns which ports are open on the router, or nil when MyMule
// does not open them (upnp = false).
func (m *Manager) Router() *portmap.State {
	if m.cfg.Router == nil {
		return nil
	}
	return m.cfg.Router()
}

// Totals returns the all-time upload and download totals, or nil when
// they are not kept.
func (m *Manager) Totals() *stats.Totals {
	if m.cfg.Totals == nil {
		return nil
	}
	t := m.cfg.Totals()
	return &t
}

func (m *Manager) SharingStatus() (*upload.Status, *share.Status) {
	var us *upload.Status
	var ss *share.Status
	if m.cfg.Upload != nil {
		st := m.cfg.Upload.Status()
		us = &st
	}
	if m.cfg.Library != nil {
		st := m.cfg.Library.Status()
		ss = &st
	}
	return us, ss
}

// SharedFile is a shared file as listed to the user.
type SharedFile struct {
	Hash     ed2k.Hash
	Name     string
	Size     int64
	Folder   string // where it is; "" for a download not finished
	Partial  bool   // a download not finished: its verified parts are shared
	Parts    int    // partial: parts of the file
	Have     int    // partial: parts verified, the ones shared
	Uploaded int64  // bytes sent of it since MyMule started
}

// SharedFiles lists every shared file, by name (nil: sharing is off).
func (m *Manager) SharedFiles() []SharedFile {
	if m.cfg.Library == nil {
		return nil
	}
	var sent map[ed2k.Hash]int64
	if m.cfg.Upload != nil {
		sent = m.cfg.Upload.SentByFile()
	}
	files := m.cfg.Library.List()
	out := make([]SharedFile, 0, len(files))
	for _, f := range files {
		s := SharedFile{Hash: f.FileHash(), Name: f.FileName(), Size: f.FileSize(), Partial: f.Partial(), Uploaded: sent[f.FileHash()]}
		if p, ok := f.(interface{ FilePath() string }); ok {
			s.Folder = filepath.Dir(p.FilePath())
		}
		if s.Partial {
			av := f.Avail()
			s.Parts = len(av)
			for _, a := range av {
				if a {
					s.Have++
				}
			}
		}
		out = append(out, s)
	}
	return out
}

// SetDownloadLimit changes the download speed limit (KB/s, 0 = none) from
// now on.
func (m *Manager) SetDownloadLimit(kbps int) { m.dlLimit.SetRate(kbps * 1024) }

// DownloadLimit is the download speed limit now (KB/s, 0 = none).
func (m *Manager) DownloadLimit() int { return m.dlLimit.Rate() / 1024 }
