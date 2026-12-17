package protocol

import (
	"context"
	"sync"
)

// connBodyBudget bounds the frame bodies one connection's exchanges may be
// reading at once: the sum of their declared lengths, stream 0 before Hello
// included (review F1). A frame that does not fit waits, without reading,
// until another body is complete or its exchange's deadline passes. A frame
// holding a reservation only ever waits for the peer's bytes, so the
// readers cannot deadlock one another. Memory still grows only as bytes
// arrive (readBody); the reservation bounds what arriving bytes can claim.
const connBodyBudget = 4 * MaxBodySize

type bodyBudget struct {
	mu   sync.Mutex
	free int
	wake chan struct{}
}

func newBodyBudget() *bodyBudget {
	return &bodyBudget{free: connBodyBudget, wake: make(chan struct{})}
}

// reserver returns the reserve callback of readFrame. Waiting ends with
// ctx's cause when ctx is done first.
func (b *bodyBudget) reserver(ctx context.Context) func(int) (func(), error) {
	return func(n int) (func(), error) {
		for {
			b.mu.Lock()
			if n <= b.free {
				b.free -= n
				b.mu.Unlock()
				var once sync.Once
				return func() { once.Do(func() { b.release(n) }) }, nil
			}
			wake := b.wake
			b.mu.Unlock()
			select {
			case <-wake:
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			}
		}
	}
}

func (b *bodyBudget) release(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.free += n
	close(b.wake)
	b.wake = make(chan struct{})
}

func (b *bodyBudget) available() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.free
}
