package transfer

import (
	"context"
	"io"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/checkpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

// X11: an offer for no place is DENIED; a place no longer wanted gets
// NOT_FOUND; a place whose job runs without a waiting worker closes the
// offer unanswered.
func TestSlotOfferAnswers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dialed, incoming := sessionPair(t, ctx)
	d, _ := NewDownloader(checkpoint.File{}, false)
	go dialed.Serve(ctx, nil, func(ctx context.Context, s *transport.Stream, frame protocol.Frame) error {
		return d.Offer(ctx, dialed, s, frame)
	})
	answer := func(root filehash.Digest) (wire.Error_Code, error) {
		s, err := incoming.OpenOffer(ctx, &wire.SlotOffer{Root: root[:]})
		if err != nil {
			t.Fatal(err)
		}
		deadline, _ := ctx.Deadline()
		s.SetDeadline(deadline)
		frame, err := protocol.ReadFrame(s)
		if err != nil {
			return 0, err
		}
		remote := new(wire.Error)
		if err := frame.Decode(remote); err != nil {
			t.Fatal(err)
		}
		return remote.Code, nil
	}
	if code, err := answer(filehash.Digest{1}); err != nil || code != wire.Error_DENIED {
		t.Fatal(code, err)
	}
	id := uploadID{dialed.PeerNodeID(), filehash.Digest{2}}
	d.remember(id, time.Hour)
	d.mu.Lock()
	d.jobs = map[filehash.Digest]int{id.root: 1}
	d.mu.Unlock()
	if _, err := answer(id.root); err != io.EOF {
		t.Fatal("offer for a running job answered", err)
	}
	d.mu.Lock()
	delete(d.jobs, id.root)
	d.mu.Unlock()
	if code, err := answer(id.root); err != nil || code != wire.Error_NOT_FOUND {
		t.Fatal(code, err)
	}
	if code, err := answer(id.root); err != nil || code != wire.Error_DENIED {
		t.Fatal("place kept after NOT_FOUND", code, err)
	}
}
