// Package ed3knet runs MyMule's ed3k node: it shares the library on ed3k,
// brings data for the downloads from there, and searches it.
//
// MyMule keeps files by their eD2K hash. ed3k names them by a BLAKE3 root, so
// a file is used on both networks once its pair of hashes is known: for our
// own files by reading them, for others from a link or a search, where it is
// only a claim until the data passed both checks (internal/download/ed3k.go).
package ed3knet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/kad"
	"mymule/ed3k/link"
	"mymule/ed3k/nat"
	"mymule/ed3k/node"

	"mymule/internal/download"
	"mymule/internal/ed2k"
	"mymule/internal/safe"
	"mymule/internal/share"
)

// Downloads is what the engine needs of the download manager.
type Downloads interface {
	ED3KWants() []download.ED3KWant
	ED3KOpen(h ed2k.Hash, root [32]byte) *download.ED3KFile
	ED3KRunning(h ed2k.Hash) bool
	ED3KBadRoot(h ed2k.Hash, root [32]byte) bool
}

// Config configures an Engine.
type Config struct {
	Dir  string // the engine's own folder
	Key  *identity.NodeKey
	Conn net.PacketConn // UDP, on the number of the eD2K TCP port (§14.1); the engine closes it
	Nick string
	// Agent names the program to other nodes.
	Agent string
	// Library is what is shared; nil shares nothing.
	Library *share.Library
	// Downloads gives the manager, nil while it does not exist yet.
	Downloads func() Downloads
	// UploadThrottle and DownloadThrottle wait for the speed limits shared
	// with eD2K.
	UploadThrottle, DownloadThrottle func(n int)
	UploadSlots                      int
	// FirstContacts joins the public network through the node list in the
	// program; FetchNodes also gets the current one over HTTPS, when that
	// is not enough.
	FirstContacts, FetchNodes bool
	Log, Debug                func(string, ...any)

	// network names a private network, for tests.
	network string
	address netip.AddrPort // reachable here, for tests
}

// Engine is a running ed3k node.
type Engine struct {
	cfg   Config
	node  *node.Node
	pairs pairs
	hints chan hint
	trees treeCache

	sent, received atomic.Int64
	resync         atomic.Bool // the library is to be looked at again

	mu     sync.Mutex
	shared map[ed2k.Hash]*sharedFile
	// hashing is the file being read for its root; toHash how many wait.
	hashing string
	toHash  int
	jobs    map[ed2k.Hash]*job
	hinted  map[netip.AddrPort]time.Time

	done chan struct{} // closed once Run ended
}

// LoadKey returns the node's key kept at path, made on first use. The node ID,
// and with it a derived eD2K user hash, comes from it.
func LoadKey(path string) (*identity.NodeKey, error) {
	key, err := identity.LoadNodeKey(path)
	if errors.Is(err, identity.ErrKeyFileMode) {
		// Made private again; where that has no effect the file system keeps
		// no permissions.
		if os.Chmod(path, 0o600) == nil {
			if key, err = identity.LoadNodeKey(path); errors.Is(err, identity.ErrKeyFileMode) {
				return identity.LoadNodeKeyAnyMode(path)
			}
		}
		return key, err
	}
	if errors.Is(err, identity.ErrKeyFileEmpty) {
		os.Remove(path) // cut short when it was made: there is no key in it
	} else if !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	if key, err = identity.GenerateNodeKey(); err != nil {
		return nil, err
	}
	return key, key.Save(path)
}

// PortMapped tells the node that its port was opened on the router.
func (e *Engine) PortMapped() { e.node.PortMappingChanged(false) }

// IsDerived reports whether a user hash is derived from some node ID.
func IsDerived(user ed2k.Hash) bool {
	_, ok := identity.ED2KHint(user)
	return ok
}

// UserHash is the eD2K user hash derived from the key's node ID (§14.2).
func UserHash(key *identity.NodeKey) ed2k.Hash { return identity.ED2KUserHash(key.NodeID()) }

// New starts the node. Run makes it take part in the network.
func New(cfg Config) (*Engine, error) {
	if cfg.Log == nil {
		cfg.Log = func(string, ...any) {}
	}
	if cfg.Debug == nil {
		cfg.Debug = func(string, ...any) {}
	}
	if err := os.MkdirAll(filepath.Join(cfg.Dir, "trees"), 0o700); err != nil {
		return nil, err
	}
	e := &Engine{cfg: cfg, hints: make(chan hint, 64), shared: map[ed2k.Hash]*sharedFile{}, jobs: map[ed2k.Hash]*job{},
		hinted: map[netip.AddrPort]time.Time{}, done: make(chan struct{})}
	count := func(total *atomic.Int64, wait func(int)) func(int) {
		return func(n int) {
			if wait != nil {
				wait(n)
			}
			total.Add(int64(n))
		}
	}
	n, err := node.Start(cfg.Conn, cfg.Key, node.Config{
		PolicyPath:       filepath.Join(cfg.Dir, "policy.dat"),
		PublishPath:      filepath.Join(cfg.Dir, "publish.dat"),
		IndexPath:        filepath.Join(cfg.Dir, "store.dat"),
		PublishNames:     true,
		NetworkName:      cfg.network,
		Address4:         cfg.address,
		Agent:            cut(cfg.Agent, 64),
		Nick:             cut(cfg.Nick, 64),
		UploadSlots:      cfg.UploadSlots,
		UploadThrottle:   count(&e.sent, cfg.UploadThrottle),
		DownloadThrottle: count(&e.received, cfg.DownloadThrottle),
		Warn:             func(err error) { cfg.Log("ed3k: %v", err) },
	})
	if err != nil {
		return nil, err
	}
	e.node = n
	return e, nil
}

// cut shortens s to at most n bytes of whole characters.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// Run takes part in the network until ctx ends, then closes the node.
func (e *Engine) Run(ctx context.Context) {
	defer close(e.done)
	defer e.cfg.Conn.Close()
	var wg sync.WaitGroup
	start := func(name string, f func(context.Context)) {
		wg.Go(func() { safe.Catch(e.cfg.Log, name, func() { f(ctx) }) })
	}
	start("ed3k network", func(ctx context.Context) {
		e.node.Maintain(ctx, e.discovery(node.Discovery{Cache: filepath.Join(e.cfg.Dir, "contacts.json"),
			OnError: func(err error) { e.cfg.Debug("ed3k: %v", err) }}))
	})
	if e.cfg.Library != nil {
		start("ed3k sharing", e.runShares)
	}
	start("ed3k downloads", e.runDownloads)
	start("ed3k contacts", e.runHints)
	<-ctx.Done()
	wg.Wait()
	if err := e.node.Close(); err != nil {
		e.cfg.Debug("ed3k: closing: %v", err)
	}
}

// Wait waits for Run to end.
func (e *Engine) Wait() { <-e.done }

// Close releases a node that never ran.
func (e *Engine) Close() {
	e.node.Close()
	e.cfg.Conn.Close()
}

// ---- first contact ----

// A hint is an eD2K peer whose user hash says that it speaks ed3k.
type hint struct {
	user ed2k.Hash
	ep   netip.AddrPort
}

const (
	fewContacts = 10        // with fewer, hinted peers are dialled (bootstrap.md §1)
	hintAgain   = time.Hour // before an address is dialled for a hint again
	maxHinted   = 4096
)

// Hint takes the user hash and eD2K address of a peer seen on eD2K or Kad.
// It never blocks.
func (e *Engine) Hint(ip netip.Addr, port uint16, user ed2k.Hash) {
	if _, ok := identity.ED2KHint(user); !ok || port == 0 {
		return
	}
	select {
	case e.hints <- hint{user, netip.AddrPortFrom(ip.Unmap(), port)}:
	default:
	}
}

func (e *Engine) contacts() int {
	v4, v6 := e.node.Contacts()
	return v4 + v6
}

func (e *Engine) runHints(ctx context.Context) {
	for {
		var h hint
		select {
		case <-ctx.Done():
			return
		case h = <-e.hints:
		}
		now := time.Now()
		if e.contacts() >= fewContacts || now.Sub(e.hinted[h.ep]) < hintAgain {
			continue
		}
		for ep, at := range e.hinted {
			if now.Sub(at) >= hintAgain {
				delete(e.hinted, ep)
			}
		}
		if len(e.hinted) >= maxHinted {
			continue
		}
		e.hinted[h.ep] = now
		dial, cancel := context.WithTimeout(ctx, 10*time.Second)
		contact, err := e.node.ConnectHint(dial, h.user, h.ep)
		cancel()
		if err != nil {
			e.cfg.Debug("ed3k: %v does not answer: %v", h.ep, err)
			continue
		}
		e.cfg.Debug("ed3k: found %v through eD2K", h.ep)
		e.join(ctx, []kad.Contact{contact})
	}
}

func (e *Engine) join(ctx context.Context, contacts []kad.Contact) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	_, err := e.node.Bootstrap(ctx, contacts)
	return err
}

// AddNode joins the network through the node of an ed3k:node link. It waits
// for the node to answer.
func (e *Engine) AddNode(ctx context.Context, text string) error {
	contacts, err := link.ParseNode(text, e.cfg.network != "")
	if err != nil {
		return err
	}
	return e.join(ctx, contacts)
}

// PreferED3K reports whether a peer, by its eD2K user hash, is reached over
// ed3k for a file that we know there (§14.4).
//
// It is called with the download manager's lock held: nothing here may call
// the manager with e.mu held.
func (e *Engine) PreferED3K(user, file ed2k.Hash) bool {
	e.mu.Lock()
	shared := e.shared[file] != nil
	var root [32]byte
	if j := e.jobs[file]; j != nil && j.active {
		root = j.root
	}
	e.mu.Unlock()
	if shared {
		return e.node.PreferED3K(user) // it can have all of it there
	}
	// Only a peer that is a source there too: another may not have the file
	// on ed3k yet, and eD2K is the way then.
	return root != [32]byte{} && e.node.DownloadsFrom(user, root)
}

// ---- status ----

// Status returns the state now.
func (e *Engine) Status() download.ED3KStatus {
	id := e.node.ID()
	st := download.ED3KStatus{ID: fmt.Sprintf("%x", id[:]), Contacts: e.contacts(), Sent: e.sent.Load(), Received: e.received.Load()}
	if a, ok := e.node.Addr().(*net.UDPAddr); ok {
		st.Port = uint16(a.Port)
	}
	var eps string
	for _, v6 := range []bool{false, true} {
		if s := e.node.Observed(v6); s.Class == nat.Open && s.Endpoint.IsValid() {
			st.Open = true
			eps += "&ep=" + s.Endpoint.String()
		}
	}
	if st.Open {
		st.Link = "ed3k:node?id=" + st.ID + eps
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st.Shared, st.Hashing, st.ToHash = len(e.shared), e.hashing, e.toHash
	for _, j := range e.jobs {
		if j.active {
			st.Downloads++
		}
	}
	return st
}
