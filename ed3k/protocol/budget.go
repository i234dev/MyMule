package protocol

import (
	"errors"
	"sync"
)

// connBodyBudget bounds the frame-body memory one connection's exchanges
// hold at once, stream 0 before Hello included (review F1). It counts the
// buffers readBody has allocated, which grow only with the bytes that
// arrived, never with a header's declared length.
//
// Nobody waits for room (review T10, §5.2 "bounding memory"): a reader that
// stopped reading would leave its bytes in QUIC's connection flow-control
// window and starve the exchanges holding the room, so all would time out.
// Every reader keeps reading; when a buffer cannot grow within the budget,
// the newest exchange still reading a body fails at once with
// ErrBodyBudget (its stream's read side is cancelled), so the older ones
// can finish. Unread bytes are bounded by the QUIC receive windows.
const connBodyBudget = 16 * MaxBodySize

// ErrBodyBudget reports an exchange given up because the connection's frame
// bodies used up their memory budget. A responder answers it Error{BUSY};
// an initiator resets the exchange.
var ErrBodyBudget = errors.New("ed3k: connection frame memory full, newest exchange given up")

type bodyBudget struct {
	mu     sync.Mutex
	used   int
	seq    uint64
	active map[*bodyReader]struct{}
}

// bodyReader accounts one frame body being read.
type bodyReader struct {
	budget *bodyBudget
	seq    uint64
	held   int
	cancel func() // ends the reader's blocked Read; may be nil
	given  bool   // given up for an older reader
}

func newBodyBudget() *bodyBudget {
	return &bodyBudget{active: make(map[*bodyReader]struct{})}
}

// start registers a new body reader. cancel, when set, must make the
// reader's pending and later Reads fail.
func (b *bodyBudget) start(cancel func()) *bodyReader {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	r := &bodyReader{budget: b, seq: b.seq, cancel: cancel}
	b.active[r] = struct{}{}
	return r
}

// grow claims n more bytes for r. When the budget is full it gives up the
// newest readers until n fits; it fails if r itself is the newest.
func (r *bodyReader) grow(n int) error {
	if r == nil {
		return nil
	}
	b := r.budget
	var cancels []func()
	b.mu.Lock()
	err := func() error {
		if r.given {
			return ErrBodyBudget
		}
		for b.used+n > connBodyBudget {
			var newest *bodyReader
			for other := range b.active {
				if !other.given && (newest == nil || other.seq > newest.seq) {
					newest = other
				}
			}
			if newest == r || newest == nil {
				return ErrBodyBudget
			}
			newest.given = true
			b.used -= newest.held
			newest.held = 0
			if newest.cancel != nil {
				cancels = append(cancels, newest.cancel)
			}
		}
		b.used += n
		r.held += n
		return nil
	}()
	b.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	return err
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

// done returns r's room once its body is complete or failed.
func (r *bodyReader) done() {
	if r == nil {
		return
	}
	b := r.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= r.held
	r.held = 0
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
