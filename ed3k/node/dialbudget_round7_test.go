package node

import (
	"net/netip"
	"testing"
	"time"

	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// ip-diversity.md §2.5 Hour: a Punch refused on a connection open before is
// an attempt starting with that Punch, not with its answer.
func TestRefusedPunchCountsFromItsStart(t *testing.T) {
	f := newFakeNet()
	d := f.dialer()
	d.timing.tries = 1
	budget, clock := newTestBudget()
	start := clock.get()
	d.budget, d.scope = budget, fileA
	d.connected = func(kad.Contact) bool { return true }
	f.answer = func(kad.Contact, uint64) ([]netip.AddrPort, error) {
		clock.add(4 * time.Second)
		return nil, &protocol.RemoteError{Code: wire.Error_DENIED}
	}
	d.connect(t.Context(), kad.ID{0x99}, nil, []kad.Contact{relA})
	if got := budget.counted(); len(got) != 1 || !got[0].at.Equal(start) {
		t.Fatal("counted", got)
	}
}
