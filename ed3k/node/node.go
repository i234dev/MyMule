// Package node composes authenticated sessions, Kad and verified transfers.
package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	"mymule/ed3k/internal/checkpoint"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	"mymule/ed3k/nat"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transfer"
	"mymule/ed3k/transport"
)

type Config struct {
	LegacyUDP    func(netip.AddrPort, []byte)
	PolicyPath   string
	PublishNames bool
	// PublishPath, when set, keeps the times of the Kad stores over a
	// restart (§10.4 step 1); without it the first stores after a start
	// are spread over 4 h.
	PublishPath string
	// IndexPath, when set, keeps the records this node holds as index
	// node or as ROUTER over a restart, each until its own end, with their
	// site counts (§10.3 Restart). A Leaf holds none and takes no path. A
	// file that can't be read is moved aside to IndexPath.damaged, told to
	// Warn, and the node starts empty (review K48).
	IndexPath string
	// Warn, when set, is told of trouble that does not keep the node from
	// running.
	Warn               func(error)
	Indexes            []kad.Contact
	NetworkName        string
	Agent, Nick        string
	Index              bool
	Address4, Address6 netip.AddrPort
	UploadSlots        int
	// UploadThrottle and DownloadThrottle wait for the program's speed
	// limits: called with the length of each piece of file data before it
	// is sent, and after it is received.
	UploadThrottle, DownloadThrottle func(n int)
	// Leaf opts out of the ROUTER role. By default a node advertises
	// ROUTER while open in ≥ 1 family (§2): it may be placed in routing
	// tables, stores records of every version-1 kind for the targets it is
	// responsible for, those of the optional extensions included (§10.3,
	// §13.1), and offers the relay service then, setting RELAY unless out of
	// slots (§9.4). A Leaf node, and an index node (Index, §2 and §11 Kad
	// duty), never sets ROUTER: it uses Kad as a client only.
	Leaf bool
}

type pendingDial struct {
	done    chan struct{}
	session *protocol.Session
	err     error
}

// Node runs one ed3k transport over a caller-owned UDP socket.
type Node struct {
	inbound      map[*protocol.Session]bool
	requests     sync.RWMutex
	refresh      chan struct{} // own Peer changed: the index node publisher
	kadRefresh   chan struct{} // own Peer changed: the Kad publisher
	relayWake    chan struct{} // a reservation ended: replace it at once (§9.4)
	downloads    *transfer.Downloader
	reservations []heldRelay                // relays holding our reservation by ID, newest first (§9.4)
	following    map[*protocol.Session]bool // reservations followSuperseded watches (review N28)
	key          *identity.NodeKey
	saveMu       sync.Mutex
	ctx          context.Context
	cancel       context.CancelFunc
	socket       *trackedSocket
	tr           *transport.Transport
	listener     *protocol.Listener
	config       Config
	id           kad.ID
	routing      *kad.Node
	uploads      *transfer.Uploader
	observed     nat.Observer
	reach        *nat.ReachTester
	relays       *nat.RelayService
	traversal    traversal
	netWatch     netWatch // used by Start, then by Maintain only

	shareMu    sync.Mutex
	shareWatch map[*shareQueue]bool // running publishers (AddShare)

	seedMu sync.Mutex
	seeds  [2][]kad.Contact // closest set of the last search lookup per family (§10.4)

	mu      sync.Mutex
	live    map[kad.Contact]*protocol.Session
	pending map[kad.Contact]*pendingDial
}

func Start(pc net.PacketConn, key *identity.NodeKey, config Config) (*Node, error) {
	if pc == nil {
		return nil, errors.New("ed3k node: nil UDP socket")
	}
	config.Indexes = append([]kad.Contact(nil), config.Indexes...)
	socket := &trackedSocket{PacketConn: pc, sent: make(map[netip.Prefix]time.Time), named: config.NetworkName != ""}
	tr, err := transport.NewTransport(socket, key, transport.Config{LegacyUDP: config.LegacyUDP, NetworkName: config.NetworkName, Index: config.Index, KnownIndex: func(id kad.ID) bool {
		return slices.ContainsFunc(config.Indexes, func(c kad.Contact) bool { return c.ID == id })
	}})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := &Node{inbound: make(map[*protocol.Session]bool), refresh: make(chan struct{}, 1), kadRefresh: make(chan struct{}, 1), relayWake: make(chan struct{}, 1), key: key, socket: socket, ctx: ctx, cancel: cancel, tr: tr, config: config,
		id: key.NodeID(),
		routing: kad.NewNode(kad.Config{ID: key.NodeID(), Named: config.NetworkName != "", Index: config.Index,
			Address4: config.Address4, Address6: config.Address6}),
		uploads: transfer.NewUploader(config.UploadSlots, config.NetworkName != ""),
		live:    make(map[kad.Contact]*protocol.Session), pending: make(map[kad.Contact]*pendingDial),
	}
	n.downloads, err = transfer.NewDownloader(checkpoint.File{Key: key, Path: config.PolicyPath, Purpose: "transfer-policy", Network: config.NetworkName}, config.NetworkName != "")
	if err != nil {
		cancel()
		tr.Close()
		return nil, err
	}
	n.downloads.Bind(tr)
	n.uploads.Throttle, n.downloads.Throttle = config.UploadThrottle, config.DownloadThrottle
	n.downloads.Source = n.sourcePeer
	n.downloads.Redial = n.redial
	n.downloads.Moved = n.keptSession
	socket.routing = n.routing
	n.routing.SetRouter(n.kadRouter)
	for _, v6 := range []bool{false, true} {
		n.routing.Table(v6).OnOnline = func() { n.offlineEnded(v6) }
	}
	if config.IndexPath != "" {
		if config.Leaf && !config.Index {
			cancel()
			tr.Close()
			return nil, errors.New("ed3k: record store path for a Leaf")
		}
		if err := n.routing.LoadIndex(n.indexFile(), time.Now()); err != nil {
			err = fmt.Errorf("ed3k: held records not loaded, starting empty: %w", err)
			// The next save must not overwrite what may still be of use.
			if moved := os.Rename(config.IndexPath, config.IndexPath+".damaged"); moved != nil {
				err = errors.Join(err, moved)
			}
			if config.Warn != nil {
				config.Warn(err)
			}
		}
	}
	if config.Address4.Addr().Is4() {
		n.observed.DeclareOpen(config.Address4, config.NetworkName != "")
	}
	if config.Address6.Addr().Is6() {
		n.observed.DeclareOpen(config.Address6, config.NetworkName != "")
	}
	n.observed.Named = config.NetworkName != ""
	n.traversal.init(n.ctx, tr.Probes(), n.observed.Named)
	n.watchNetwork(&n.netWatch, time.Now()) // the socket's address before the first Hello
	n.relays = nat.NewRelayService(n.tr, &n.observed, config.NetworkName != "", n.servesRelay, n.advertised)
	n.relays.Index = config.Index
	n.relays.LongIdle = func(id kad.ID) bool {
		return config.Index || slices.ContainsFunc(config.Indexes, func(c kad.Contact) bool { return c.ID == id })
	}
	n.relays.OnLost = n.relayLost
	if err := protocol.ValidateHello(n.hello(false)); err != nil {
		cancel()
		tr.Close()
		return nil, err
	}
	ln, err := protocol.ListenWithHello(tr, func(addr net.Addr) *wire.Hello {
		ep, _ := endpoint.UDP(addr)
		return n.hello(ep.Addr().Is6())
	})
	if err != nil {
		cancel()
		tr.Close()
		return nil, err
	}
	n.listener = ln
	n.reach = nat.NewReachTester(n.tr, n.traversal.inbox, config.NetworkName != "", n.routing.Table, n.Connect)
	go n.uploads.RunOffers(n.ctx, n.callback)
	go n.watchSleep(n.ctx, sleepTick)
	go n.accept()
	return n, nil
}

func (n *Node) hello(ipv6 bool) *wire.Hello {
	now := time.Now()
	v4, v6 := n.observed.State(false, now), n.observed.State(true, now)
	local := &wire.Hello{Agent: n.config.Agent, Nick: n.config.Nick, Nat: uint32(v4.Class)}
	if ep := n.advertised(false); ep.IsValid() {
		local.Ep4 = endpoint.Append(nil, ep)
	}
	if ep := n.advertised(true); ep.IsValid() {
		local.Ep6 = endpoint.Append(nil, ep)
	}
	if ipv6 {
		local.Nat = uint32(v6.Class)
	}
	open := v4.Class == nat.Open || v6.Class == nat.Open
	if n.router() && open {
		local.Caps |= 1 << 0 // §2: ROUTER while open in ≥ 1 family
	}
	if n.config.Index {
		local.Caps |= 1 << 2
	}
	if open && n.relays.Available() {
		local.Caps |= 1 << 1 // §9.4: RELAY while open and with a free slot
	}
	return local
}

// router reports whether this node takes the ROUTER role while open: on by
// default, off for an index node and for a Leaf (§2).
func (n *Node) router() bool { return !n.config.Leaf && !n.config.Index }

// servesRelay: a ROUTER offers the relay service (§9), an index node
// offers it too (§11).
func (n *Node) servesRelay() bool {
	if n.config.Index {
		return true
	}
	now := time.Now()
	return n.router() && (n.observed.State(false, now).Class == nat.Open || n.observed.State(true, now).Class == nat.Open)
}

// advertised is the endpoint the node advertises in a family (§9.2), or
// invalid when the socket cannot send in that family.
func (n *Node) advertised(ipv6 bool) netip.AddrPort {
	v4, v6 := n.families()
	if ipv6 && !v6 || !ipv6 && !v4 {
		return netip.AddrPort{}
	}
	local := n.socketEndpoint(ipv6)
	if !local.IsValid() {
		bound, _ := endpoint.UDP(n.socket.LocalAddr())
		local = netip.AddrPortFrom(netip.IPv6Unspecified(), bound.Port()) // port only
	}
	return n.observed.Advertised(ipv6, local, time.Now())
}

func (n *Node) accept() {
	for {
		session, err := n.listener.Accept(n.ctx)
		if err != nil {
			return
		}
		n.noteInbound(session)
		n.mu.Lock()
		n.inbound[session] = true
		n.mu.Unlock()
		go func() { defer func() { n.mu.Lock(); delete(n.inbound, session); n.mu.Unlock() }(); n.serve(session) }()
	}
}

func (n *Node) serve(session *protocol.Session) {
	kadHandler := n.routing.Handler(session)
	handler := func(ctx context.Context, frame protocol.Frame) (proto.Message, error) {
		switch frame.Type {
		case protocol.TypeReachTest:
			return n.reach.Handle(ctx, session, frame)
		case protocol.TypeRelay, protocol.TypePunch:
			return n.relays.Handle(ctx, session, frame)
		default:
			n.requests.RLock()
			defer n.requests.RUnlock()
			if n.ctx.Err() != nil {
				return nil, n.ctx.Err()
			}
			return kadHandler(ctx, frame)
		}
	}
	upload := n.uploads.Handler(session)
	_ = session.Serve(n.ctx, handler, func(ctx context.Context, stream *transport.Stream, frame protocol.Frame) error {
		if frame.Type == protocol.TypeSlotOffer {
			return n.downloads.Offer(ctx, session, stream, frame)
		}
		return upload(ctx, stream, frame)
	})
}

func (n *Node) Addr() net.Addr                  { return n.listener.Addr() }
func (n *Node) Share(file *transfer.SharedFile) { n.uploads.Share(file) }
func (n *Node) Unshare(root filehash.Digest)    { n.uploads.Unshare(root) }
func (n *Node) Observed(ipv6 bool) nat.State    { return n.observed.State(ipv6, time.Now()) }

func (n *Node) indexFile() checkpoint.File {
	return checkpoint.File{Path: n.config.IndexPath, Network: n.config.NetworkName, Purpose: "kad-index", Key: n.key}
}
func (n *Node) saveIndex() error {
	if n.config.IndexPath == "" {
		return nil
	}
	n.saveMu.Lock()
	defer n.saveMu.Unlock()
	return n.routing.SaveIndex(n.indexFile(), time.Now())
}

func (n *Node) Close() error {
	n.cancel()
	err := errors.Join(n.listener.Close(), n.tr.Close())
	n.requests.Lock()
	defer n.requests.Unlock()
	return errors.Join(err, n.saveIndex())
}

// Connect dials an explicitly supplied address and requires its expected
// node ID. The connection kept with the peer in that family is used
// instead, whichever side opened it and whatever its remote address: it
// carries the requests of both sides (§4.6, §10.2; review K19, K33). A
// check dial (transport.WithCheckDial) uses only a connection this node
// opened to that endpoint, and otherwise dials beside the peer's one.
func (n *Node) Connect(ctx context.Context, contact kad.Contact) (*protocol.Session, error) {
	if !endpoint.Allowed(contact.Endpoint, n.config.NetworkName != "") {
		return nil, endpoint.ErrEndpoint
	}
	n.mu.Lock()
	if old := n.live[contact]; usableSession(old) {
		n.mu.Unlock()
		return old, nil
	}
	n.mu.Unlock()
	if !transport.IsCheckDial(ctx) {
		if kept := n.familySession(ctx, contact); kept != nil {
			return kept, nil
		}
	}
	n.mu.Lock()
	if old := n.live[contact]; usableSession(old) {
		n.mu.Unlock()
		return old, nil
	}
	if dial := n.pending[contact]; dial != nil {
		n.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-dial.done:
			return dial.session, dial.err
		}
	}
	dial := &pendingDial{done: make(chan struct{})}
	n.pending[contact] = dial
	n.mu.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(n.ctx, cancel)
	dial.session, dial.err = protocol.Dial(ctx, n.tr, net.UDPAddrFromAddrPort(contact.Endpoint),
		contact.ID, n.hello(contact.Endpoint.Addr().Is6()))
	stop()
	cancel()
	if dial.err == nil {
		n.dialled(contact, dial.session)
	}
	n.mu.Lock()
	delete(n.pending, contact)
	if dial.err == nil {
		n.keepLive(contact, dial.session)
	}
	close(dial.done)
	n.mu.Unlock()
	return dial.session, dial.err
}

// dialled takes what a session this node opened tells of both ends.
func (n *Node) dialled(contact kad.Contact, session *protocol.Session) {
	now := time.Now()
	// Only a report that changed the adopted endpoint or address is an
	// own address change (§9.2, §10.4); Observe is false for the many
	// that confirm it (review router 1).
	if n.observed.Observe(session, now) {
		status := n.observed.State(contact.Endpoint.Addr().Is6(), now)
		if status.Endpoint.IsValid() {
			n.routing.Table(contact.Endpoint.Addr().Is6()).SetAddress(status.Endpoint)
		}
		n.refreshShares()
	}
	n.routing.Table(contact.Endpoint.Addr().Is6()).ObserveOutbound(session, now)
}

// keepLive serves a session this node opened and keeps it for Connect. n.mu
// is held.
func (n *Node) keepLive(contact kad.Contact, session *protocol.Session) {
	n.live[contact] = session
	context.AfterFunc(session.Context(), func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.live[contact] == session {
			delete(n.live, contact)
		}
	})
	go n.serve(session)
}

// ErrNoHint is returned by ConnectHint for a user hash not derived from a
// node ID.
var ErrNoHint = errors.New("ed3k: the user hash gives no node ID")

// ConnectHint dials an eD2K peer whose user hash is derived from its node ID
// (§14.2), at ep: its address and, as UDP port, its eD2K TCP port (§14.1).
// The hint is no proof: the handshake is, and the contact returned carries
// the node ID it proved. Callers bound how often they dial one address.
func (n *Node) ConnectHint(ctx context.Context, user [16]byte, ep netip.AddrPort) (kad.Contact, error) {
	obf, ok := identity.ED2KHint(user)
	if !ok || obf == identity.ObfID(n.id) {
		return kad.Contact{}, ErrNoHint
	}
	if !endpoint.Allowed(ep, n.config.NetworkName != "") {
		return kad.Contact{}, endpoint.ErrEndpoint
	}
	n.mu.Lock()
	for c, s := range n.live {
		if identity.ObfID(c.ID) == obf && c.Endpoint == ep && usableSession(s) {
			n.mu.Unlock()
			return c, nil
		}
	}
	n.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(n.ctx, cancel)()
	session, err := protocol.DialHint(ctx, n.tr, net.UDPAddrFromAddrPort(ep), obf, n.hello(ep.Addr().Is6()))
	if err != nil {
		return kad.Contact{}, err
	}
	contact := kad.Contact{ID: session.PeerNodeID(), Endpoint: ep}
	n.dialled(contact, session)
	n.mu.Lock()
	n.keepLive(contact, session)
	n.mu.Unlock()
	return contact, nil
}

// Contacts counts the routing table entries of each family.
func (n *Node) Contacts() (v4, v6 int) {
	return len(n.routing.Table(false).Closest(n.id, 5000)), len(n.routing.Table(true).Closest(n.id, 5000))
}

// ID is the node's ID.
func (n *Node) ID() kad.ID { return n.id }

// usableSession reports a live session on the connection kept with its
// peer: new requests go there (§4.6, review K19/T11). A loser restored
// within the grace period is current again although Superseded closed.
func usableSession(s *protocol.Session) bool {
	return s != nil && s.Context().Err() == nil && s.Current()
}

// peerSessionWait bounds the wait for a peer's connection that is still in
// the accept queue or exchanging Hello.
const peerSessionWait = 2 * time.Second

// peerSession finds the session of the connection the transport keeps with
// a peer in one family, whichever side opened it.
var peerSession = func(ctx context.Context, t *transport.Transport, id kad.ID, ipv4 bool) *protocol.Session {
	return protocol.WaitPeerSession(ctx, t, id, ipv4)
}

// familySession returns the usable session of the connection kept with the
// contact's node in the contact's family, whatever its remote address.
func (n *Node) familySession(ctx context.Context, contact kad.Contact) *protocol.Session {
	wait, cancel := context.WithTimeout(ctx, peerSessionWait)
	defer cancel()
	if s := peerSession(wait, n.tr, contact.ID, contact.Endpoint.Addr().Is4()); usableSession(s) {
		return s
	}
	return nil
}

// Lookup walks one address family, starting with configured or learned peers.
// A search without seeds of its own starts also from the closest set of the
// last search in that family (§10.4 Searching sources for many files): where
// two targets share closest nodes, the second asks them on open connections.
func (n *Node) Lookup(ctx context.Context, request *wire.KadRequest, ipv6 bool, seeds []kad.Contact) ([]kad.Result, error) {
	f := familyIndex(ipv6)
	search := request != nil && request.Search != nil && seeds == nil
	if search {
		n.seedMu.Lock()
		seeds = slices.Clone(n.seeds[f])
		n.seedMu.Unlock()
	}
	results, err := n.routing.Lookup(ctx, request, ipv6, seeds, n.kadConnect())
	if search && len(results) > 0 {
		closest := make([]kad.Contact, 0, len(results))
		for _, r := range results {
			closest = append(closest, r.Contact)
		}
		n.seedMu.Lock()
		n.seeds[f] = closest
		n.seedMu.Unlock()
	}
	return results, err
}

// Download verifies a file block by block over an authenticated session.
func (n *Node) Download(ctx context.Context, contact kad.Contact, root filehash.Digest, size uint64, dst io.Writer) error {
	session, err := n.Connect(ctx, contact)
	if err != nil {
		return err
	}
	return n.downloads.Download(ctx, session, root, size, dst)
}

// Reach asks a directly connected peer to arrange a reachability probe.
func (n *Node) Reach(ctx context.Context, contact kad.Contact) (bool, netip.AddrPort, error) {
	session, err := n.Connect(ctx, contact)
	if err != nil {
		return false, netip.AddrPort{}, err
	}
	return n.reach.Ask(ctx, session)
}

// Punch asks a verified relay to introduce target, then authenticates target
// directly at the endpoints returned by the relay and at a PROBE's source,
// all dialled at once (§9.5 step 4). It is one try through one relay.
func (n *Node) Punch(ctx context.Context, relay kad.Contact, target kad.ID) (*protocol.Session, error) {
	if s := n.liveSession(target); s != nil {
		return s, nil
	}
	s, out := n.dialer().try(ctx, target, nil, []kad.Contact{relay})
	if s != nil {
		return s, nil
	}
	if len(out.errs) == 0 {
		return nil, ErrUnreachable
	}
	return nil, errors.Join(out.errs...)
}

// DownloadsFrom reports whether the peer with this derived user hash is a
// source of root for a running download: connected for it, or holding our
// place in its queue.
func (n *Node) DownloadsFrom(user [16]byte, root filehash.Digest) bool {
	if _, ok := identity.ED2KHint(user); !ok {
		return false
	}
	return n.downloads.WaitingAt(user, root)
}

// PreferED3K is the opt-in coexistence decision for a classic peer (§14.4).
// Match an authenticated session or a queue place or slot held over ed3k in
// either direction, connected or not, never just a shared address.
func (n *Node) PreferED3K(user [16]byte) bool {
	if _, ok := identity.ED2KHint(user); !ok || n.ctx.Err() != nil {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for s := range n.inbound {
		if s.Context().Err() == nil && identity.ED2KUserHash(s.PeerNodeID()) == user {
			return true
		}
	}
	for c, s := range n.live {
		if s.Context().Err() == nil && identity.ED2KUserHash(c.ID) == user {
			return true
		}
	}
	return n.downloads.WaitingFor(user) || n.uploads.Holds(user)
}
