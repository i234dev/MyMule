package obfs

import (
	"container/list"
	"net/netip"
	"time"

	"mymule/ed3k/identity"
)

const (
	fragmentLifetime   = 3 * time.Second
	maxPerSource       = 4
	maxIncomplete      = 65536
	maxIncompleteBytes = 4 << 20
)

type fragmentKey struct {
	source    netip.AddrPort
	acceptor  [identity.ObfIDSize]byte
	direction byte
	id        byte
}

type incomplete struct {
	key           fragmentKey
	expiry        time.Time
	total, count  int
	size, onWire  int
	pieces        [15][]byte
	seen          uint16
	global, local *list.Element
}

// assembly is owned by the socket's only reader. The queues are in order
// of first arrival, and duplicates leave both the contents and age intact.
type assembly struct {
	byKey    map[fragmentKey]*incomplete
	bySource map[netip.AddrPort]*list.List
	order    list.List
	bytes    int
}

func (a *assembly) remove(msg *incomplete) {
	source := a.bySource[msg.key.source]
	source.Remove(msg.local)
	if source.Len() == 0 {
		delete(a.bySource, msg.key.source)
	}
	a.order.Remove(msg.global)
	delete(a.byKey, msg.key)
	a.bytes -= msg.size
}

func (a *assembly) expire(now time.Time) {
	for first := a.order.Front(); first != nil; first = a.order.Front() {
		msg := first.Value.(*incomplete)
		if now.Before(msg.expiry) {
			return
		}
		a.remove(msg)
	}
}

func (a *assembly) add(key fragmentKey, index, total int, piece []byte, wireBytes int, now time.Time) ([]byte, int) {
	a.expire(now)
	msg := a.byKey[key]
	if msg == nil {
		if a.byKey == nil {
			a.byKey = make(map[fragmentKey]*incomplete)
			a.bySource = make(map[netip.AddrPort]*list.List)
		}
		source := a.bySource[key.source]
		if source != nil && source.Len() >= maxPerSource {
			a.remove(source.Front().Value.(*incomplete))
		}
		if a.order.Len() >= maxIncomplete {
			a.remove(a.order.Front().Value.(*incomplete))
		}
		source = a.bySource[key.source]
		if source == nil {
			source = list.New()
			a.bySource[key.source] = source
		}
		msg = &incomplete{key: key, expiry: now.Add(fragmentLifetime), total: total}
		msg.local = source.PushBack(msg)
		msg.global = a.order.PushBack(msg)
		a.byKey[key] = msg
	}
	flag := uint16(1) << index
	if msg.total != total || msg.seen&flag != 0 {
		return nil, 0
	}
	if msg.size+len(piece) > maxQUICSize {
		a.remove(msg)
		return nil, 0
	}
	msg.pieces[index] = piece
	msg.seen |= flag
	msg.count++
	msg.size += len(piece)
	msg.onWire += wireBytes
	a.bytes += len(piece)
	if msg.count == msg.total {
		result := make([]byte, 0, msg.size)
		for _, part := range msg.pieces[:msg.total] {
			result = append(result, part...)
		}
		a.remove(msg)
		if len(result) > 0 && result[0]&0x80 != 0 {
			return result, msg.onWire
		}
		return nil, 0
	}
	for a.bytes > maxIncompleteBytes {
		a.remove(a.order.Front().Value.(*incomplete))
	}
	return nil, 0
}
