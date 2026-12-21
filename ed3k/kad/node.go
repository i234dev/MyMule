package kad

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/netip"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// Config declares the node's routing addresses and whether it serves as an
// index node for the implemented record kinds.
type Config struct {
	ID                 ID
	Named              bool
	Address4, Address6 netip.AddrPort
	Index              bool
	// MaxRecords is how many records the store holds; 0 sizes it from
	// memory (docs/store-eviction.md §2). Each publisher host address, site
	// and block may hold a share of it (see recordStore).
	MaxRecords int
	// LevelSize is the files one keyword target holds before FULL (§10.8);
	// 0 = the default of the role: 100,000 at a Kad router (the spec's
	// initial value), 1,024 at an index node (operator's choice, §11).
	LevelSize int
}

// Node serves core Kad requests and keeps separate verified routing tables.
type Node struct {
	config  Config
	v4, v6  *Table
	records recordStore
	router  atomic.Pointer[func(ipv6 bool) bool]
	indexes indexClient
	dialIn  dialInChecks
	rate    storeRate
	// searches bounds the searches run against the store (§10.3).
	searches storeRate
	refresh  chan struct{} // bounds the refresh lookups running at once
}

// SetRouter supplies whether this node is a ROUTER that is open in a family
// (Hello says ROUTER and nat = 1). Such a node is responsible for a target
// when it knows fewer than K closer contacts (§10.3).
func (n *Node) SetRouter(router func(ipv6 bool) bool) { n.router.Store(&router) }

func (n *Node) isRouter(ipv6 bool) bool {
	f := n.router.Load()
	return f != nil && *f != nil && (*f)(ipv6)
}

func NewNode(config Config) *Node {
	node := &Node{
		config: config,
		v4:     NewTable(config.ID, false, config.Named),
		v6:     NewTable(config.ID, true, config.Named),
	}
	if !node.v4.SetAddress(config.Address4) {
		node.config.Address4 = netip.AddrPort{}
	}
	if !node.v6.SetAddress(config.Address6) {
		node.config.Address6 = netip.AddrPort{}
	}
	node.records.init(config)
	node.rate.index = config.Index
	node.searches.index, node.searches.search = config.Index, true
	node.refresh = make(chan struct{}, refreshLookups)
	if !config.Index {
		node.records.far = node.farFunc
	}
	rand.Read(node.records.secret[:])
	return node
}

func (n *Node) Table(ipv6 bool) *Table {
	if ipv6 {
		return n.v6
	}
	return n.v4
}

// Handler binds Kad requests to their authenticated session.
func (n *Node) Handler(session *protocol.Session) protocol.Handler {
	if peer, err := endpoint.UDP(session.RemoteAddr()); err == nil && !session.Initiated() {
		n.Table(peer.Addr().Is6()).ObserveInbound(session, time.Now())
	}
	return func(_ context.Context, frame protocol.Frame) (proto.Message, error) {
		if frame.Type != protocol.TypeKadRequest {
			return nil, protocol.ErrUnsupported
		}
		request := new(wire.KadRequest)
		var encoded signedEncodings
		err := frame.DecodeChecked(request, func(raw []byte) error {
			encoded = signedWireFields(raw)
			return nil
		})
		if err != nil {
			return nil, err
		}
		if err := validateRequest(request); err != nil {
			return nil, err
		}
		return n.answer(session, request, encoded, time.Now())
	}
}

func validateRequest(r *wire.KadRequest) error {
	if len(r.Target) != 16 || r.Search != nil && r.Store != nil {
		return protocol.ErrMalformed
	}
	if q := r.Search; q != nil && len(q.All)+len(q.None)+len(q.Exts) > 64 {
		return protocol.ErrMalformed
	}
	if s := r.Store; s != nil {
		if signedKind(r.Kind) && len(s.Signer) != 0 && len(s.Signer) != 32 {
			return protocol.ErrMalformed
		}
		if r.Kind == wire.Kind_SOURCE {
			if len(s.Also)%16 != 0 || len(s.FileNames) > 1+len(s.Also)/16 {
				return protocol.ErrMalformed
			}
			for _, name := range s.FileNames {
				if len(name) > 255 || !utf8.ValidString(name) {
					return protocol.ErrMalformed
				}
			}
		}
	}
	return nil
}

// ownPosition is the routing ID this node judges "closer" by: that of its
// adopted endpoint in the connection's family, else that of the endpoint the
// requester observed (§10.3). adopted reports the first case.
func (n *Node) ownPosition(session *protocol.Session) (own ID, adopted, ok bool) {
	peer, err := endpoint.UDP(session.RemoteAddr())
	if err != nil {
		return ID{}, false, false
	}
	if self, adopted := n.Table(peer.Addr().Is6()).Own(); adopted {
		return self, true, true
	}
	observed, _ := endpoint.Parse(session.PeerHello().Observed)
	if !endpoint.Allowed(observed, n.config.Named) || observed.Addr().Is6() != peer.Addr().Is6() {
		return ID{}, false, false
	}
	return RoutingID(n.config.ID, observed.Addr(), n.config.Named), false, true
}

func storedKind(r *wire.KadRequest) bool {
	return r.Kind == wire.Kind_NONE || r.Kind == wire.Kind_SOURCE || r.Kind == wire.Kind_NOTE ||
		(r.Kind == wire.Kind_KEYWORD && (r.Search == nil || r.Level <= 15))
}

func (n *Node) answer(session *protocol.Session, r *wire.KadRequest, encoded signedEncodings, now time.Time) (*wire.KadAnswer, error) {
	target := ID(r.Target)
	answer := new(wire.KadAnswer)
	peer, _ := endpoint.UDP(session.RemoteAddr())
	ipv6 := peer.Addr().Is6()
	own, adopted, ok := n.ownPosition(session)
	if ok && !n.config.Index {
		if r.Want&1 != 0 {
			answer.Nodes4 = n.answerContacts(n.v4, target, own)
		}
		if r.Want&2 != 0 {
			answer.Nodes6 = n.answerContacts(n.v6, target, own)
		}
	}
	declined := declinedKind(r.Kind) && !n.config.Index // an index node answers them not responsible (§11)
	answer.Responsible = (storedKind(r) || declined) && n.responsible(target, ipv6, own, adopted)
	if !answer.Responsible || r.Kind == wire.Kind_NONE {
		return answer, nil
	}
	if declined {
		if r.Store != nil {
			results, err := declineStore(r.Kind, r.Store)
			if err != nil {
				return nil, err
			}
			answer.Results = results
		}
		return answer, nil
	}
	defer n.records.status(recordTarget{target, r.Kind}, answer, now)
	switch {
	case r.Store != nil:
		results, err := n.storeRecords(session, r, encoded, now)
		if err != nil {
			return nil, err
		}
		answer.Results = results
	case r.Search != nil:
		// Searches per address and kind are bounded; beyond, Error{BUSY}
		// with retry_after (§10.3; internal review 6, kad 1).
		if wait := n.searches.take(peer.Addr(), r.Kind, now); wait > 0 {
			return nil, &protocol.RemoteError{Code: wire.Error_BUSY, RetryAfter: (wait + time.Second - 1).Truncate(time.Second)}
		}
		n.records.search(recordTarget{target, r.Kind}, r.Search, answer, now)
	}
	return answer, nil
}

// responsible applies §10.3 Responsibility: an index node for every
// target; a ROUTER open in the connection's family when it knows fewer than
// K closer contacts there. Only the connection's family counts.
func (n *Node) responsible(target ID, ipv6 bool, own ID, adopted bool) bool {
	switch {
	case n.config.Index:
		return true
	case adopted && n.isRouter(ipv6):
		return n.Table(ipv6).closerCount(target, own, bucketSize) < bucketSize
	}
	return false
}

// storeRecords answers every record of a Store in field order, then every
// target of also (§10.3): records not of the request's kind are REJECTED
// rather than left out, so later entries do not shift and read as STORED.
func (n *Node) storeRecords(session *protocol.Session, r *wire.KadRequest, encoded signedEncodings, now time.Time) ([]wire.StoreResult, error) {
	s := r.Store
	switch {
	case r.Kind == wire.Kind_SOURCE && s.Source == nil,
		r.Kind == wire.Kind_KEYWORD && len(s.Files) == 0,
		r.Kind == wire.Kind_NOTE && s.Note == nil:
		return nil, protocol.ErrMalformed
	}
	var results []wire.StoreResult
	held := 0
	answer := func(result func() wire.StoreResult) {
		if held >= 256 {
			results = append(results, wire.StoreResult_REJECTED)
		} else {
			results = append(results, result())
		}
		held++
	}
	rejected := func() wire.StoreResult { return wire.StoreResult_REJECTED }
	var sourceResults []wire.StoreResult
	if s.Source != nil {
		answer(func() wire.StoreResult {
			if r.Kind != wire.Kind_SOURCE {
				return wire.StoreResult_REJECTED
			}
			sourceResults = n.storeSource(session, r, now)
			return sourceResults[0]
		})
	}
	pub := session.PeerKey()
	if len(s.Signer) != 0 {
		pub = s.Signer
	}
	peer, err := endpoint.UDP(session.RemoteAddr())
	// A peer reached over an address not acceptable in this network (a LAN
	// peer over a private address on the public network) stores no record
	// (ip-diversity.md §1, Protocol.md §8.2 (8)); SOURCE checks it in source.
	acceptable := err == nil && endpoint.Allowed(peer, n.config.Named)
	forwarded := len(s.Signer) != 0
	signed := func(record *wire.Signed, original []byte) wire.StoreResult {
		if !acceptable {
			return wire.StoreResult_REJECTED
		}
		return n.storeSigned(r, pub, peer.Addr(), forwarded, record, original, now)
	}
	for i, record := range s.Files {
		answer(func() wire.StoreResult {
			if r.Kind != wire.Kind_KEYWORD || i >= len(encoded.files) {
				return wire.StoreResult_REJECTED
			}
			return signed(record, encoded.files[i])
		})
	}
	if s.Note != nil {
		answer(func() wire.StoreResult {
			if r.Kind != wire.Kind_NOTE {
				return wire.StoreResult_REJECTED
			}
			return signed(s.Note, encoded.note)
		})
	}
	// Record fields of kinds this node does not store (§10.3 field list).
	others := len(s.Members) + len(s.Aliases) + len(s.Names) + len(s.Mail)
	for _, present := range []bool{s.Head != nil, len(s.Sealed) != 0, s.Anon != nil} {
		if present {
			others++
		}
	}
	for range others {
		answer(rejected)
	}
	if len(sourceResults) > 1 {
		results = append(results, sourceResults[1:]...)
	}
	return results, nil
}

// storeSigned answers one KEYWORD or NOTE record of a Store. Cheap checks
// come before the Ed25519 verification (review K27): the sender's rate per
// kind, a copy of the record held, and the store-wide share of the sending
// address. A valid record not newer than the held one is OLDER before any
// address limit is consulted (ip-diversity.md §2.4, Protocol.md §10.8): the
// share is checked here only for a key not held, and putSigned judges a held
// one, OLDER first, so the Store path and putSigned agree (review K40).
func (n *Node) storeSigned(r *wire.KadRequest, pub []byte, peer netip.Addr, forwarded bool, record *wire.Signed, original []byte, now time.Time) wire.StoreResult {
	target := ID(r.Target)
	if original == nil || r.Kind == wire.Kind_KEYWORD && r.Level > 15 || CheckSignedWire(original) != nil {
		return wire.StoreResult_REJECTED
	}
	if !n.rate.allow(peer, r.Kind, now) {
		return wire.StoreResult_BUSY // over its request rate (§10.3)
	}
	key, keyed := heldKey(pub, r.Kind, target, uint8(r.Level), record)
	if keyed && n.records.identical(recordTarget{target, r.Kind}, key, record, forwarded, now) {
		return wire.StoreResult_OLDER // byte-identical to the one held (§11 Load)
	}
	if !n.records.admits(recordTarget{target, r.Kind}, key, keyed, peer, now) {
		return wire.StoreResult_REJECTED
	}
	body, clean, err := VerifyRecord(pub, r.Kind, target, uint8(r.Level), record, now, true)
	if err != nil {
		return wire.StoreResult_REJECTED
	}
	return n.records.putSigned(recordTarget{target, r.Kind}, [32]byte(pub), peer, clean, body, uint8(r.Level), forwarded, now)
}

func (n *Node) answerContacts(table *Table, target, own ID) []byte {
	var result []byte
	var limits diversity
	count := 0
	for _, c := range table.Closest(target, 128*bucketSize) {
		if !closer(RoutingID(c.ID, c.Endpoint.Addr(), n.config.Named), own, target) {
			break
		}
		if !table.exempt(c.Endpoint) && !limits.add(groups(c.Endpoint.Addr()), 2, 4) {
			continue
		}
		result = appendContact(result, c)
		count++
		if count == 16 {
			break
		}
	}
	return result
}

// Scan just the record envelopes whose original encoding is size-limited.
type signedEncodings struct {
	files [][]byte
	note  []byte
	notes [][]byte
}

func signedWireFields(body []byte) (encoded signedEncodings) {
	for field := range byteFields(body) {
		if field.number != 5 {
			continue
		}
		for nested := range byteFields(field.value) {
			switch nested.number {
			case 2:
				encoded.files = append(encoded.files, nested.value)
			case 3:
				encoded.note = append(encoded.note, nested.value...)
			}
		}
	}
	return
}

type byteField struct {
	number protowire.Number
	value  []byte
}

func byteFields(body []byte) func(func(byteField) bool) {
	return func(yield func(byteField) bool) {
		for len(body) > 0 {
			number, typ, n := protowire.ConsumeTag(body)
			if n < 0 {
				return
			}
			body = body[n:]
			if typ == protowire.BytesType {
				value, n := protowire.ConsumeBytes(body)
				if n < 0 || !yield(byteField{number, value}) {
					return
				}
				body = body[n:]
			} else {
				n := protowire.ConsumeFieldValue(number, typ, body)
				if n < 0 {
					return
				}
				body = body[n:]
			}
		}
	}
}

func (n *Node) storeSource(session *protocol.Session, r *wire.KadRequest, now time.Time) []wire.StoreResult {
	results := make([]wire.StoreResult, 1+len(r.Store.Also)/16)
	observed, err := endpoint.UDP(session.RemoteAddr())
	source, ok := n.source(session.PeerNodeID(), r.Store.Source, observed)
	own, adopted, positioned := n.ownPosition(session)
	for i := range results {
		// At most 256 records per Store, every one after the 256th
		// REJECTED (§10.3): targets 0 to 255 (internal review 6, kad low).
		if err != nil || !ok || i >= 256 {
			results[i] = wire.StoreResult_REJECTED
			continue
		}
		// Each target is a record stored: one sender's SOURCE records are
		// bounded per second like its signed ones (§10.3; internal review 5,
		// item 2), before the zone is judged, so a sender over its rate
		// costs no table walk (internal review 6, kad low).
		if !n.rate.allow(observed.Addr(), wire.Kind_SOURCE, now) {
			results[i] = wire.StoreResult_BUSY
			continue
		}
		target := ID(r.Target)
		if i != 0 {
			target = ID(r.Store.Also[16*(i-1) : 16*i])
			// Each also target is a store of its own: one outside the zone
			// is FAR (§10.3, review K20).
			if !positioned || !n.responsible(target, observed.Addr().Is6(), own, adopted) {
				results[i] = wire.StoreResult_FAR
				continue
			}
		}
		var name string
		if i < len(r.Store.FileNames) {
			name = r.Store.FileNames[i]
		}
		results[i] = n.records.putSource(recordTarget{target, wire.Kind_SOURCE}, source, name, observed.Addr(), now)
	}
	return results
}

func (n *Node) source(id ID, supplied *wire.Peer, observed netip.AddrPort) (*wire.Peer, bool) {
	if len(supplied.Id) != 0 || !endpoint.Allowed(observed, n.config.Named) ||
		len(supplied.Ep4) != 0 && len(supplied.Ep4) != 6 || len(supplied.Ep6) != 0 && len(supplied.Ep6) != 18 {
		return nil, false
	}
	peer := &wire.Peer{Id: bytes.Clone(id[:]), Ep4: bytes.Clone(supplied.Ep4), Ep6: bytes.Clone(supplied.Ep6),
		Relays4: bytes.Clone(supplied.Relays4), Relays6: bytes.Clone(supplied.Relays6)}
	if observed.Addr().Is4() {
		peer.Ep4 = endpoint.Append(nil, observed)
	} else {
		peer.Ep6 = endpoint.Append(nil, observed)
	}
	return peer, n.validSource(peer)
}

func (n *Node) validSource(peer *wire.Peer) bool {
	if peer == nil || len(peer.Id) != 16 || len(peer.Ep4)+len(peer.Ep6)+len(peer.Relays4)+len(peer.Relays6) == 0 {
		return false
	}
	for i, raw := range [][]byte{peer.Ep4, peer.Ep6} {
		if len(raw) == 0 {
			continue
		}
		ep, err := endpoint.Parse(raw)
		if err != nil || ep.Addr().Is6() != (i == 1) || !endpoint.Allowed(ep, n.config.Named) {
			return false
		}
	}
	for i, raw := range [][]byte{peer.Relays4, peer.Relays6} {
		stride := 22
		if i == 1 {
			stride = 34
		}
		contacts, err := DecodeContacts(raw, i == 1, n.config.Named)
		if err != nil || len(contacts) > 2 || len(contacts)*stride != len(raw) {
			return false
		}
	}
	return true
}
