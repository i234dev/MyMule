package kad

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/netip"
	"slices"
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
// index node, which stores the core record kinds.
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
		var encoded storeEncodings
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

// stores reports whether this node stores the request's kind: every kind of
// version 1 at a router (§10.3, §13.1; review E1), the core ones at an index
// node (§11). A KEYWORD search above level 15 is answered as by a node not
// responsible.
func (n *Node) stores(r *wire.KadRequest) bool {
	switch r.Kind {
	case wire.Kind_NONE, wire.Kind_SOURCE, wire.Kind_NOTE:
		return true
	case wire.Kind_KEYWORD:
		return r.Search == nil || r.Level <= 15
	}
	return known(r.Kind) && !n.config.Index
}

func (n *Node) answer(session *protocol.Session, r *wire.KadRequest, encoded storeEncodings, now time.Time) (*wire.KadAnswer, error) {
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
	answer.Responsible = n.stores(r) && n.responsible(target, ipv6, own, adopted)
	if !answer.Responsible || r.Kind == wire.Kind_NONE {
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

// storeBatch is the records one Store may hold (§10.3).
const storeBatch = 256

// storeRecords answers every record of a Store in field order, then every
// target of also (§10.3): records not of the request's kind are REJECTED
// rather than left out, so later entries do not shift and read as STORED.
func (n *Node) storeRecords(session *protocol.Session, r *wire.KadRequest, encoded storeEncodings, now time.Time) ([]wire.StoreResult, error) {
	s := r.Store
	from := n.sender(session, r)
	var results, also []wire.StoreResult
	ofKind := false
	// take answers count records of a field holding those of kinds.
	take := func(count int, store func(i int) wire.StoreResult, kinds ...wire.Kind) {
		mine := slices.Contains(kinds, r.Kind)
		ofKind = ofKind || mine && count > 0
		for i := range count {
			result := wire.StoreResult_REJECTED
			if mine && len(results) < storeBatch {
				result = store(i)
			}
			results = append(results, result)
		}
	}
	signed := func(field protowire.Number, records ...*wire.Signed) func(int) wire.StoreResult {
		return func(i int) wire.StoreResult { return n.storeSigned(r, from, records[i], encoded.at(field, i), now) }
	}
	take(one(s.Source != nil), func(int) wire.StoreResult {
		all := n.storeSource(session, r, from, encoded, now)
		also = all[1:]
		return all[0]
	}, wire.Kind_SOURCE, wire.Kind_LIVE, wire.Kind_SUB, wire.Kind_PROXY, wire.Kind_SVC)
	take(len(s.Files), signed(2, s.Files...), wire.Kind_KEYWORD)
	take(one(s.Note != nil), signed(3, s.Note), wire.Kind_NOTE)
	take(one(s.Head != nil), signed(5, s.Head), wire.Kind_HEAD, wire.Kind_HIDDEN, wire.Kind_PART)
	take(len(s.Members), signed(7, s.Members...), wire.Kind_MEMBER)
	take(one(len(s.Sealed) != 0), func(int) wire.StoreResult { return n.storeFriend(session, r, from, now) }, wire.Kind_FRIEND)
	take(one(s.Anon != nil), signed(10, s.Anon), wire.Kind_ANON, wire.Kind_GATE)
	take(len(s.Aliases), signed(11, s.Aliases...), wire.Kind_ALIAS)
	take(len(s.Names), signed(13, s.Names...), wire.Kind_NAME, wire.Kind_CLAIM)
	take(len(s.Mail), func(i int) wire.StoreResult { return n.storeMail(r, from, s.Mail[i], now) }, wire.Kind_MAIL)
	if !ofKind {
		return nil, protocol.ErrMalformed
	}
	return append(results, also...), nil
}

func one(present bool) int {
	if present {
		return 1
	}
	return 0
}

// A storeSender is who a Store's records come from.
type storeSender struct {
	// pub is the key signed records are checked and counted under: the
	// connection's, or Store.signer when forwarded (§10.7).
	pub       []byte
	forwarded bool
	ip        netip.Addr
	// acceptable: a peer reached over an address not acceptable in this
	// network (a LAN peer over a private address on the public network) stores
	// no record (ip-diversity.md §1, Protocol.md §8.2 (8)).
	acceptable bool
}

func (n *Node) sender(session *protocol.Session, r *wire.KadRequest) storeSender {
	peer, err := endpoint.UDP(session.RemoteAddr())
	from := storeSender{pub: session.PeerKey(), ip: peer.Addr(), acceptable: err == nil && endpoint.Allowed(peer, n.config.Named)}
	if signedKind(r.Kind) && len(r.Store.Signer) != 0 {
		from.pub, from.forwarded = r.Store.Signer, true
	}
	return from
}

// storeSigned answers one signed record of a Store. Cheap checks come before
// the Ed25519 verification (review K27): the sender's rate per kind, the
// record's form and content, a copy of the record held, and the store-wide
// share of the sending address. A valid record not newer than the held one
// is OLDER before any address limit is consulted (ip-diversity.md §2.4,
// Protocol.md §10.8): the share is checked here only for a key not held, and
// putUntil judges a held one, OLDER first (review K40).
func (n *Node) storeSigned(r *wire.KadRequest, from storeSender, record *wire.Signed, original []byte, now time.Time) wire.StoreResult {
	target := recordTarget{ID(r.Target), r.Kind}
	if !from.acceptable || original == nil || r.Kind == wire.Kind_KEYWORD && r.Level > 15 ||
		signerRequired(r.Kind) && !from.forwarded || CheckSignedWire(original) != nil {
		return wire.StoreResult_REJECTED
	}
	if !n.rate.allow(from.ip, r.Kind, now) {
		return wire.StoreResult_BUSY // over its request rate (§10.3)
	}
	opened, err := openSigned(from.pub, r.Kind, target.target, uint8(r.Level), record, n.config.Named, now, true)
	if err != nil {
		return wire.StoreResult_REJECTED
	}
	if n.records.identical(target, opened.key, [32]byte(from.pub), record, from.forwarded, now) {
		return wire.StoreResult_OLDER // byte-identical to the one held (§11 Load)
	}
	if !n.records.admits(target, opened.key, from.ip, now) {
		return n.records.overResult()
	}
	// The rate counts signature verifications: a joint head takes up to 6.
	for range opened.checks {
		if !n.rate.allow(from.ip, r.Kind, now) {
			return wire.StoreResult_BUSY
		}
	}
	if opened.verify() != nil {
		return wire.StoreResult_REJECTED
	}
	return n.records.putUntil(target, [32]byte(from.pub), from.ip, opened.signed, opened.record, opened.until, uint8(r.Level), from.forwarded, now)
}

// storeFriend answers a FRIEND record: bound to the connection as a source
// record, checked by size only (friend.md §4).
func (n *Node) storeFriend(session *protocol.Session, r *wire.KadRequest, from storeSender, now time.Time) wire.StoreResult {
	if !from.acceptable || len(r.Store.Sealed) != 384 {
		return wire.StoreResult_REJECTED
	}
	if !n.rate.allow(from.ip, r.Kind, now) {
		return wire.StoreResult_BUSY
	}
	p := peerStore{sealed: bytes.Clone(r.Store.Sealed)}
	id := session.PeerNodeID()
	copy(p.id[:], id[:])
	p.pub = p.id
	return n.records.putPeer(recordTarget{ID(r.Target), r.Kind}, p, from.ip, now)
}

// storeMail answers a MAIL record, checked by size only (mail.md §4).
func (n *Node) storeMail(r *wire.KadRequest, from storeSender, sealed []byte, now time.Time) wire.StoreResult {
	if !from.acceptable || len(sealed) != 1024 {
		return wire.StoreResult_REJECTED
	}
	if !n.rate.allow(from.ip, r.Kind, now) {
		return wire.StoreResult_BUSY
	}
	return n.records.putMail(recordTarget{ID(r.Target), r.Kind}, bytes.Clone(sealed), from.ip, now)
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

// storeEncodings holds, per Store field that carries Signed records, their
// original encodings, whose size is limited (§10.7).
type storeEncodings map[protowire.Number][][]byte

// at returns the original encoding of record i of a field, nil if none.
func (e storeEncodings) at(field protowire.Number, i int) []byte {
	if i >= len(e[field]) {
		return nil
	}
	return e[field][i]
}

func signedWireFields(body []byte) storeEncodings {
	encoded := make(storeEncodings)
	for field := range byteFields(body) {
		if field.number != 5 {
			continue
		}
		for nested := range byteFields(field.value) {
			switch nested.number {
			case 2, 7, 11, 13: // repeated
				encoded[nested.number] = append(encoded[nested.number], nested.value)
			case 3, 5, 10, 16, 17: // a singular field sent twice is merged
				if len(encoded[nested.number]) == 0 {
					encoded[nested.number] = [][]byte{{}}
				}
				encoded[nested.number][0] = append(encoded[nested.number][0], nested.value...)
			}
		}
	}
	return encoded
}

// signedEncodings is the same for the records of a KadAnswer (lookup.go).
type signedEncodings struct {
	files, notes [][]byte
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

// storeSource answers the source record of a Store and, for SOURCE, every
// also target (§10.3): SOURCE, the kinds stored like it (LIVE, SUB), and
// PROXY and SVC with their signed ad.
func (n *Node) storeSource(session *protocol.Session, r *wire.KadRequest, from storeSender, encoded storeEncodings, now time.Time) []wire.StoreResult {
	s := r.Store
	targets := 1
	if r.Kind == wire.Kind_SOURCE {
		targets += len(s.Also) / 16
	}
	results := make([]wire.StoreResult, targets)
	observed, err := endpoint.UDP(session.RemoteAddr())
	source, ok := n.source(session.PeerNodeID(), s.Source, observed)
	own, adopted, positioned := n.ownPosition(session)
	for i := range results {
		// At most 256 records per Store, every one after the 256th
		// REJECTED (§10.3): targets 0 to 255 (internal review 6, kad low).
		if err != nil || !ok || i >= storeBatch {
			results[i] = wire.StoreResult_REJECTED
			continue
		}
		// Each target is a record stored: one sender's SOURCE records are
		// bounded per second like its signed ones (§10.3; internal review 5,
		// item 2), before the zone is judged, so a sender over its rate
		// costs no table walk (internal review 6, kad low).
		if !n.rate.allow(from.ip, r.Kind, now) {
			results[i] = wire.StoreResult_BUSY
			continue
		}
		p := peerStore{source: source, keep: r.Kind == wire.Kind_SOURCE && len(s.Also) != 0}
		copy(p.id[:], source.Id)
		p.pub = p.id
		target := recordTarget{ID(r.Target), r.Kind}
		if i != 0 {
			target.target = ID(s.Also[16*(i-1) : 16*i])
			// Each also target is a store of its own: one outside the zone
			// is FAR (§10.3, review K20).
			if !positioned || !n.responsible(target.target, observed.Addr().Is6(), own, adopted) {
				results[i] = wire.StoreResult_FAR
				continue
			}
		}
		if r.Kind == wire.Kind_SOURCE && i < len(s.FileNames) {
			p.name = s.FileNames[i]
		}
		if r.Kind == wire.Kind_SOURCE && i == 0 {
			// http and links are the request's target's only (§10.3).
			var fits [2]bool
			p.http, fits[0] = cleanSources(s.Http)
			p.links, fits[1] = cleanSources(s.Links)
			if !fits[0] || !fits[1] {
				results[i] = wire.StoreResult_REJECTED
				continue
			}
		}
		if adKind(r.Kind) {
			if results[i] = n.openAd(&p, r, from, encoded, now); results[i] != wire.StoreResult_STORED {
				continue
			}
		}
		results[i] = n.records.putPeer(target, p, from.ip, now)
	}
	return results
}

// openAd checks the signed ad of a PROXY or SVC record, which is always
// the connection's (proxy.md §9, service.md §5.1).
func (n *Node) openAd(p *peerStore, r *wire.KadRequest, from storeSender, encoded storeEncodings, now time.Time) wire.StoreResult {
	ad, field := r.Store.Proxy, protowire.Number(16)
	if r.Kind == wire.Kind_SVC {
		ad, field = r.Store.Service, 17
	}
	original := encoded.at(field, 0)
	if ad == nil || original == nil || CheckSignedWire(original) != nil {
		return wire.StoreResult_REJECTED
	}
	opened, err := openSigned(from.pub, r.Kind, ID(r.Target), 0, ad, n.config.Named, now, true)
	if err != nil {
		return wire.StoreResult_REJECTED
	}
	if !n.records.admits(recordTarget{ID(r.Target), r.Kind}, recordKey{pub: p.id}, from.ip, now) {
		return n.records.overResult()
	}
	if opened.verify() != nil {
		return wire.StoreResult_REJECTED
	}
	p.pub, p.ad, p.until = [32]byte(from.pub), opened.signed, opened.until
	return wire.StoreResult_STORED
}

// Limits of http and links in a Kad record (http-source.md §1, §2;
// hoster.md §2). A storing node checks limits only and never fetches.
const (
	maxRecordLinks = 3
	maxRecordURL   = 256
)

// cleanSources copies a record's http or links without unknown fields;
// false when over a limit, which refuses the source record.
func cleanSources(sources []*wire.HttpSource) ([]*wire.HttpSource, bool) {
	if len(sources) > maxRecordLinks {
		return nil, false
	}
	var out []*wire.HttpSource
	for _, h := range sources {
		if h == nil || len(h.Url) > maxRecordURL || len(h.Hashes) > maxRecordURL {
			return nil, false
		}
		c := &wire.HttpSource{Url: h.Url, Offset: h.Offset, Length: h.Length, Expires: h.Expires, Hashes: h.Hashes}
		if x := h.Sealed; x != nil {
			if len(x.Key) > 32 || len(x.Iv) > 16 || len(x.Digest) > 32 {
				return nil, false
			}
			c.Sealed = &wire.SealedChunk{Alg: x.Alg, Key: bytes.Clone(x.Key), Iv: bytes.Clone(x.Iv), Digest: bytes.Clone(x.Digest)}
		}
		out = append(out, c)
	}
	return out, true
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
