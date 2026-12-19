package protocol

import (
	"errors"
	"sync"
	"sync/atomic"
)

// connBodyBudget bounds the frame-body memory one connection's exchanges
// hold at once, stream 0 before Hello included (review F1). It counts the
// buffers readBody has allocated, which grow only with the bytes that
// arrived, never with a header's declared length, and a compressed body's
// decompressed copy once Decode made it. A frame keeps its room until the
// exchange is done with it: a request until its answer is sent, an answer
// until it is decoded (review W3).
//
// Nobody waits for room (review T10, §5.2 "bounding memory"): a reader that
// stopped reading would leave its bytes in QUIC's connection flow-control
// window and starve the exchanges holding the room, so all would time out.
// Every reader keeps reading; when a buffer cannot grow within the budget,
// the newest exchange still reading a body fails at once with
// ErrBodyBudget (its stream's read side is cancelled), so the older ones
// can finish. A frame already read is never given up. Unread bytes are
// bounded by the QUIC receive windows.
const connBodyBudget = 16 * MaxBodySize

// processBodyBudget bounds the frame-body memory of all connections of the
// process together (review W3). A claim beyond it fails at once with
// ErrBodyBudget, like one beyond its connection's budget.
const processBodyBudget = 256 << 20

// processBodies is the room claimed against processBodyBudget.
var processBodies atomic.Int64

// ErrBodyBudget reports an exchange given up because frame bodies used up
// their memory budget, of the connection or of the process. It is always a
// local refusal, never the peer's fault: a responder answers it
// Error{BUSY}; an initiator resets the exchange, and Request returns it
// (callers must not count it as a failure of the peer, review W5).
var ErrBodyBudget = errors.New("ed3k: frame memory full, exchange given up")

type bodyBudget struct {
	mu     sync.Mutex
	limit  int
	used   int
	seq    uint64
	active map[*bodyReader]struct{}
}

// bodyReader accounts one frame body, from its first byte until the
// exchange is done with the frame.
type bodyReader struct {
	budget *bodyBudget
	seq    uint64
	cancel func() // ends the reader's blocked Read; may be nil

	// cancelMu orders a cancellation against finish: a reader that
	// finished reading is never cancelled (review W4). Lock order:
	// cancelMu, then budget.mu.
	cancelMu sync.Mutex

	// Guarded by budget.mu (reading also by cancelMu for writes).
	held    int
	reading bool // still reading its body: may be given up
	given   bool // given up for an older reader
	closed  bool // done ran: holds nothing and claims nothing
}

func newBodyBudget() *bodyBudget {
	return &bodyBudget{limit: connBodyBudget, active: make(map[*bodyReader]struct{})}
}

// start registers a new body reader. cancel, when set, must make the
// reader's pending and later Reads fail.
func (b *bodyBudget) start(cancel func()) *bodyReader {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	r := &bodyReader{budget: b, seq: b.seq, cancel: cancel, reading: true}
	b.active[r] = struct{}{}
	return r
}

// grow claims n more bytes for r. When the connection's budget is full it
// gives up the newest readers still reading, newer than r, until n fits;
// it fails if none is left. It fails too when the process budget is full.
// A reader done already claims nothing.
func (r *bodyReader) grow(n int) error {
	if r == nil {
		return nil
	}
	b := r.budget
	var given []*bodyReader
	b.mu.Lock()
	err := func() error {
		if r.closed {
			return nil
		}
		if r.given {
			return ErrBodyBudget
		}
		for b.used+n > b.limit {
			var newest *bodyReader
			for other := range b.active {
				if other.reading && !other.given && other.seq > r.seq && (newest == nil || other.seq > newest.seq) {
					newest = other
				}
			}
			if newest == nil {
				return ErrBodyBudget
			}
			newest.given = true
			b.used -= newest.held
			processBodies.Add(-int64(newest.held))
			newest.held = 0
			given = append(given, newest)
		}
		if processBodies.Add(int64(n)) > processBodyBudget {
			processBodies.Add(-int64(n))
			return ErrBodyBudget
		}
		b.used += n
		r.held += n
		return nil
	}()
	b.mu.Unlock()
	for _, other := range given {
		other.interrupt()
	}
	return err
}

// interrupt cancels a given-up reader's Reads unless it finished reading.
func (r *bodyReader) interrupt() {
	r.cancelMu.Lock()
	defer r.cancelMu.Unlock()
	r.budget.mu.Lock()
	reading := r.reading
	r.budget.mu.Unlock()
	if reading && r.cancel != nil {
		r.cancel()
	}
}

// finish marks r's body as read (it can no longer be given up) and reports
// whether it was given up before that.
func (r *bodyReader) finish() (given bool) {
	if r == nil {
		return false
	}
	r.cancelMu.Lock()
	defer r.cancelMu.Unlock()
	r.budget.mu.Lock()
	defer r.budget.mu.Unlock()
	r.reading = false
	return r.given
}

// givenUp reports whether r lost its room to an older reader.
func (r *bodyReader) givenUp() bool {
	if r == nil {
		return false
	}
	r.budget.mu.Lock()
	defer r.budget.mu.Unlock()
	return r.given
}

// done returns r's room once the exchange is done with its frame. It may
// run more than once.
func (r *bodyReader) done() {
	if r == nil {
		return
	}
	r.cancelMu.Lock()
	defer r.cancelMu.Unlock()
	b := r.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if r.closed {
		return
	}
	b.used -= r.held
	processBodies.Add(-int64(r.held))
	r.held = 0
	r.reading = false
	r.closed = true
	delete(b.active, r)
}

func (b *bodyBudget) inUse() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

func (b *bodyBudget) seqNow() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.seq
}

// setLimit changes the connection's budget (tests only).
func (b *bodyBudget) setLimit(limit int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.limit = limit
}
