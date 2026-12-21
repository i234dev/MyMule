package node

import (
	"net/netip"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/kad"
)

// Review D1 item 3, §2.5 "Limit is per file": one file's failed dials fill
// only that file's share; other files and node dials go on. Past the
// memory backstop, a file holding its share is kept for later, others are
// still dialled, and nothing is evicted.
func TestDialBudgetCapPerFile(t *testing.T) {
	b, _ := newTestBudget()
	// One attempt per /16 and per host: only the caps can refuse.
	addr := func(file, j int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{byte(20 + j>>8), byte(j), byte(file), 1}), 1)
	}
	begin := func(f, j int) error {
		c, err := b.begin(fileScope(filehash.Digest{byte(f), 1}), addr(f, j), kad.ID{byte(f), byte(j)})
		c.done(false)
		return err
	}
	for j := range dialFileCap {
		if err := begin(0, j); err != nil {
			t.Fatalf("attempt %d refused: %v", j, err)
		}
	}
	if err := begin(0, dialFileCap); err == nil {
		t.Fatal("file over its cap dialled")
	}
	if err := begin(1, 0); err != nil {
		t.Fatal("other file refused:", err)
	}
	if _, err := b.begin(dialScope{}, ap("12.0.0.2:1"), kad.ID{6}); err != nil {
		t.Fatal("node dial refused:", err)
	}

	// Backstop: fill the budget with full files; a file holding most of
	// its cap is now over its even share, a new file is not.
	b, _ = newTestBudget()
	const heavy = 250
	for j := range 500 {
		begin(heavy, j)
	}
	for f := 0; b.total < dialBudgetCap; f++ {
		for j := range dialFileCap {
			begin(f, j)
		}
	}
	if err := begin(heavy, 600); err == nil {
		t.Fatal("file over its share dialled past the backstop")
	}
	if err := begin(200, 0); err != nil {
		t.Fatal("new file refused at the backstop:", err)
	}
	if b.total > 2*dialBudgetCap || len(b.files[filehash.Digest{heavy, 1}]) != 500 {
		t.Fatalf("%d attempts; heavy file holds %d", b.total, len(b.files[filehash.Digest{heavy, 1}]))
	}
}

// Review D1 item 6: one holder's failure stands when another holder of
// the shared attempt cancels.
func TestDialBudgetCancelKeepsFailure(t *testing.T) {
	b, _ := newTestBudget()
	ep := ap("198.18.0.1:1")
	a := mustBegin(t, b, fileA, ep, 1)
	c := mustBegin(t, b, fileA, ep, 1)
	a.done(false)
	c.cancel()
	if got := b.counted(); len(got) != 1 || got[0].pending {
		t.Fatalf("%d attempts counted after a failure and a cancel", len(got))
	}
	// Cancelled by every holder, none failed: not counted.
	c1 := mustBegin(t, b, fileB, ep, 2)
	c2 := mustBegin(t, b, fileB, ep, 2)
	c1.cancel()
	c2.cancel()
	if got := b.counted(); len(got) != 1 {
		t.Fatalf("%d attempts counted after two cancels", len(got))
	}
}

// Review D1 item 8: the retry time is when every exceeded limit has room,
// not when the first counted attempt in one of them ends.
func TestDialBudgetWakeWhenAllClear(t *testing.T) {
	b, clock := newTestBudget()
	t0 := clock.get()
	mustBegin(t, b, fileA, ap("198.18.0.2:1"), 1).done(false) // site ends t0+1h
	clock.add(10 * time.Minute)
	mustBegin(t, b, fileA, ap("198.18.0.3:1"), 2).done(false)
	clock.add(20 * time.Minute)
	mustBegin(t, b, fileA, ap("198.18.0.1:1"), 3).done(false) // host ends t0+1h30
	clock.add(10 * time.Minute)
	mustBegin(t, b, fileA, ap("198.18.0.1:2"), 4).done(false)
	d := mustRefuse(t, b, fileA, ap("198.18.0.1:3"), 5)
	if want := t0.Add(90 * time.Minute); !d.until.Equal(want) {
		t.Fatalf("retry at %v, want %v", d.until.Sub(t0), want.Sub(t0))
	}
	clock.add(d.until.Sub(clock.get()))
	mustBegin(t, b, fileA, ap("198.18.0.1:3"), 5)
}
