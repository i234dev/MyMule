package transfer

import (
	"context"
	"testing"
	"time"

	"mymule/ed3k/internal/checkpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// One BUSY with a short retry_after on hash values makes a one-source job
// fail at once: the worker skips every block, sends done, and Assemble
// runs no second pass because nobody failed.
func TestReviewJobBusyOnceFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := threeBlockFile(t)
	refusals := 0
	src := &scriptedUploader{file: f, hash: func(s *transport.Stream, req *wire.HashRequest) bool {
		if refusals < 2 {
			refusals++
			protocol.WriteFrame(s, &wire.Error{Code: wire.Error_BUSY, RetryAfter: 1}, false)
			return true
		}
		return false
	}}
	a, ai := sessionPair(t, ctx)
	go ai.ServeExchange(ctx, nil, src.serve)
	d, _ := NewDownloader(checkpoint.File{}, false)
	dst := &memStorage{b: make([]byte, f.Size())}
	err := d.Assemble(ctx, []*protocol.Session{a}, f.Root(), f.Size(), dst, nil)
	src.mu.Lock()
	defer src.mu.Unlock()
	t.Logf("Assemble: %v; hash counts asked %v; later FileRequests %d (done=%v)", err, src.hashes, len(src.requests), len(src.requests) > 0 && src.requests[len(src.requests)-1].Done)
	if err != nil {
		t.Fatal("job failed after one transient BUSY")
	}
}
