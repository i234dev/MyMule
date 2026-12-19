package kad

import (
	"errors"
	"sync"
	"time"

	"mymule/ed3k/protocol"
)

// Index redial policy of §11 **Redial**.
const (
	indexRedialMin  = 30 * time.Second
	indexRedialMax  = 10 * time.Minute
	indexStableTime = 60 * time.Second
)

// ErrIndexBackoff reports that an index node may not be dialled yet.
var ErrIndexBackoff = errors.New("ed3k: index node redial back-off")

type indexDial struct {
	next    time.Time         // no dial (or request, after retry_after) before
	busy    time.Time         // Error{BUSY}: in use, but no request before
	wait    time.Duration     // back-off charged by the next failed try
	session *protocol.Session // the connection being watched
	// gap: next is only the redial wait after a normal end (or a
	// retry_after of an answering index node), no failed try: the index
	// node stays the one in use through it (review K29).
	gap bool
}

// indexClient keeps the client side of §11: one index node in use at a time
// and the redial back-off of each listed index node.
type indexClient struct {
	mu      sync.Mutex
	dials   map[ID]*indexDial
	current ID
	using   bool
}

func (x *indexClient) dial(id ID) *indexDial {
	if x.dials == nil {
		x.dials = make(map[ID]*indexDial)
	}
	d := x.dials[id]
	if d == nil {
		d = &indexDial{wait: indexRedialMin}
		x.dials[id] = d
	}
	return d
}

// usable: a held connection is used as it is; otherwise only once the
// back-off has passed.
func (x *indexClient) usable(id ID, now time.Time) bool {
	return !now.Before(x.dial(id).next)
}

// failed charges one failed try: no redial for the current wait, which then
// doubles up to 10 min.
func (x *indexClient) failed(id ID, now time.Time) {
	d := x.dial(id)
	d.next = later(d.next, now.Add(d.wait))
	d.wait = min(2*d.wait, indexRedialMax)
	d.gap = false
	if x.using && x.current == id {
		x.using = false
	}
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// watch follows a new connection: one open 60 s resets the wait to 30 s
// once it ends; one ending sooner, even after a handshake, is a failed try.
func (x *indexClient) watch(id ID, session *protocol.Session, now time.Time) {
	d := x.dial(id)
	if d.session == session {
		return
	}
	d.session = session
	d.next, d.gap = time.Time{}, false
	done := session.Context().Done()
	go func() {
		<-done
		end := time.Now()
		x.mu.Lock()
		defer x.mu.Unlock()
		if d.session != session {
			return
		}
		d.session = nil
		if end.Sub(now) >= indexStableTime {
			d.wait = indexRedialMin
			d.next = later(d.next, end.Add(indexRedialMin))
			d.gap = true
			return
		}
		x.failed(id, end)
	}()
}

// retryAfter honours a longer retry_after of the index node's Error (§5.6).
func (x *indexClient) retryAfter(id ID, until time.Time) {
	d := x.dial(id)
	d.next = later(d.next, until)
}

// PickIndex returns the index node in use: the current one while it is
// usable or only waiting out the redial gap after a normal end, else the
// first usable one of list, which then becomes current (§11 **One index
// node at a time**: a client moves on only when the one in use is
// unreachable; review K29). False when every one is backing off.
func (n *Node) PickIndex(list []Contact, now time.Time) (Contact, bool) {
	x := &n.indexes
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.using {
		for _, c := range list {
			if c.ID == x.current && (x.usable(c.ID, now) || x.dial(c.ID).gap) {
				return c, true
			}
		}
	}
	for _, c := range list {
		if x.usable(c.ID, now) {
			x.current, x.using = c.ID, true
			return c, true
		}
	}
	return Contact{}, false
}
