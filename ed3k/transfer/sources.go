package transfer

import (
	"net/netip"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// Source exchange (§12.1): a FileStatus carries peers this uploader had a
// verified connection with for the file in the last hour, at most
// want_sources and 50, at most once per 10 min to a downloader.
const (
	sourceAge      = time.Hour
	sourceInterval = 10 * time.Minute
	maxSources     = 50
	sourcesPerFile = 64
)

type sourceRecord struct {
	peer *wire.Peer
	at   time.Time
}

// recordSourceLocked notes a verified connection for a shared file: its
// observed endpoint, an acceptable claimed endpoint of the other family and
// at most 2 relays per family.
func (u *Uploader) recordSourceLocked(o *owner, observed netip.AddrPort, now time.Time) {
	if u.files[o.id.root] == nil || !endpoint.Allowed(observed, u.named) {
		return
	}
	p := &wire.Peer{Id: append([]byte(nil), o.id.peer[:]...), Relays4: o.relays4, Relays6: o.relays6}
	if observed.Addr().Is4() {
		p.Ep4 = endpoint.Append(nil, observed)
	} else {
		p.Ep6 = endpoint.Append(nil, observed)
	}
	if hello := o.session.PeerHello(); hello != nil {
		other := hello.Ep6
		if observed.Addr().Is6() {
			other = hello.Ep4
		}
		if ep, err := endpoint.Parse(other); err == nil && endpoint.Allowed(ep, u.named) && ep.Addr().Is4() != observed.Addr().Is4() {
			if ep.Addr().Is4() {
				p.Ep4 = endpoint.Append(nil, ep)
			} else {
				p.Ep6 = endpoint.Append(nil, ep)
			}
		}
	}
	if u.sources == nil {
		u.sources = make(map[[32]byte]map[nodeID]sourceRecord)
	}
	table := u.sources[o.id.root]
	if table == nil {
		table = make(map[nodeID]sourceRecord)
		u.sources[o.id.root] = table
	}
	if _, ok := table[o.id.peer]; !ok && len(table) >= sourcesPerFile {
		var oldest nodeID
		first := true
		for id, r := range table {
			if first || r.at.Before(table[oldest].at) {
				oldest, first = id, false
			}
		}
		delete(table, oldest)
	}
	table[o.id.peer] = sourceRecord{peer: p, at: now}
}

// pickSourcesLocked returns the sources for a request; ok is false when the
// downloader asked less than 10 min ago, or too many asked. Calling it
// counts as an answer.
func (u *Uploader) pickSourcesLocked(id uploadID, want uint32, now time.Time) (_ []*wire.Peer, ok bool) {
	if u.sourcesSent == nil {
		u.sourcesSent = make(map[nodeID]time.Time)
	}
	if last, asked := u.sourcesSent[id.peer]; asked && now.Sub(last) < sourceInterval {
		return nil, false
	}
	if len(u.sourcesSent) >= 8192 {
		for peer, at := range u.sourcesSent {
			if now.Sub(at) >= sourceInterval {
				delete(u.sourcesSent, peer)
			}
		}
		if len(u.sourcesSent) >= 8192 {
			return nil, false
		}
	}
	u.sourcesSent[id.peer] = now
	limit := int(min(want, maxSources))
	var out []*wire.Peer
	for peer, r := range u.sources[id.root] {
		if len(out) == limit {
			break
		}
		if peer == id.peer || now.Sub(r.at) >= sourceAge {
			continue
		}
		out = append(out, proto.CloneOf(r.peer))
	}
	return out, true
}

// answerSources answers a later FileRequest asking for sources. Within the
// 10 min limit the request is not answered (§12.1).
func (u *Uploader) answerSources(stream *transport.Stream, id uploadID, want uint32, now time.Time) error {
	u.mu.Lock()
	sources, ok := u.pickSourcesLocked(id, want, now)
	u.mu.Unlock()
	if !ok {
		return nil
	}
	_ = stream.SetWriteDeadline(time.Now().Add(writeWait))
	return protocol.WriteFrame(stream, &wire.FileStatus{Sources: sources}, true)
}
