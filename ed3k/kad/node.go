package kad

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/netip"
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
}

// Node serves core Kad requests and keeps separate verified routing tables.
type Node struct {
	config  Config
	v4, v6  *Table
	records recordStore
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
	node.records.sets = make(map[recordTarget]map[recordKey]storedRecord)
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
		if (r.Kind == wire.Kind_KEYWORD || r.Kind == wire.Kind_NOTE) && len(s.Signer) != 0 && len(s.Signer) != 32 {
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

func (n *Node) ownPosition(session *protocol.Session) (ID, bool) {
	peer, err := endpoint.UDP(session.RemoteAddr())
	if err != nil {
		return ID{}, false
	}
	own := n.config.Address4
	if peer.Addr().Is6() {
		own = n.config.Address6
	}
	if !own.IsValid() {
		own, _ = endpoint.Parse(session.PeerHello().Observed)
		if !endpoint.Allowed(own, n.config.Named) || own.Addr().Is6() != peer.Addr().Is6() {
			return ID{}, false
		}
	}
	return RoutingID(n.config.ID, own.Addr(), n.config.Named), true
}

func (n *Node) answer(session *protocol.Session, r *wire.KadRequest, encoded signedEncodings, now time.Time) (*wire.KadAnswer, error) {
	target := ID(r.Target)
	answer := new(wire.KadAnswer)
	if own, ok := n.ownPosition(session); ok && !n.config.Index {
		if r.Want&1 != 0 {
			answer.Nodes4 = n.answerContacts(n.v4, target, own)
		}
		if r.Want&2 != 0 {
			answer.Nodes6 = n.answerContacts(n.v6, target, own)
		}
	}
	answer.Responsible = n.config.Index &&
		(r.Kind == wire.Kind_NONE || r.Kind == wire.Kind_SOURCE || r.Kind == wire.Kind_NOTE ||
			(r.Kind == wire.Kind_KEYWORD && (r.Search == nil || r.Level <= 15)))
	if !answer.Responsible || r.Kind == wire.Kind_NONE {
		return answer, nil
	}
	defer n.records.status(recordTarget{target, r.Kind}, answer, now)
	switch {
	case r.Store != nil:
		switch r.Kind {
		case wire.Kind_SOURCE:
			if r.Store.Source == nil {
				return nil, protocol.ErrMalformed
			}
			answer.Results = n.storeSource(session, r, now)
		case wire.Kind_KEYWORD, wire.Kind_NOTE:
			records, original := r.Store.Files, encoded.files
			if r.Kind == wire.Kind_NOTE {
				if r.Store.Note == nil {
					return nil, protocol.ErrMalformed
				}
				records, original = []*wire.Signed{r.Store.Note}, [][]byte{encoded.note}
			}
			if len(records) == 0 {
				return nil, protocol.ErrMalformed
			}
			pub := session.PeerKey()
			if len(r.Store.Signer) != 0 {
				pub = r.Store.Signer
			}
			peer, _ := endpoint.UDP(session.RemoteAddr())
			for i, signed := range records {
				result := wire.StoreResult_REJECTED
				if i < 256 && i < len(original) && (r.Kind != wire.Kind_KEYWORD || r.Level <= 15) && CheckSignedWire(original[i]) == nil {
					record, clean, err := VerifyRecord(pub, r.Kind, target, uint8(r.Level), signed, now, true)
					if err == nil {
						result = n.records.putSigned(recordTarget{target, r.Kind}, [32]byte(pub), peer.Addr(), clean, record, uint8(r.Level), len(r.Store.Signer) != 0, now)
					}
				}
				answer.Results = append(answer.Results, result)
			}
		}
	case r.Search != nil:
		n.records.search(recordTarget{target, r.Kind}, r.Search, answer, now)
	}
	return answer, nil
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
	for i := range results {
		if err != nil || !ok || i > 256 {
			results[i] = wire.StoreResult_REJECTED
			continue
		}
		target := ID(r.Target)
		if i != 0 {
			target = ID(r.Store.Also[16*(i-1) : 16*i])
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
