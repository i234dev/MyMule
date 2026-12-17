package nat

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

func testRelay() *RelayService {
	observer := &Observer{Named: true}
	return NewRelayService(nil, observer, true, func() bool { return false }, func(v6 bool) netip.AddrPort {
		if v6 {
			return netip.MustParseAddrPort("[fd00::5]:4662")
		}
		return netip.MustParseAddrPort("10.0.0.5:4662")
	})
}

// Review N4, §9.5 Who may ask: T charges one punch, not one per endpoint,
// and answers BUSY over its limit instead of a declining Punch. PROBEs are
// shared over I's endpoints, at most 3 to one seen does not mark.
func TestPunchLimitPerPunch(t *testing.T) {
	r := testRelay()
	relay := netip.MustParseAddrPort("10.0.0.9:1")
	p := &wire.Punch{PeerId: make([]byte, 16), Seen: 1, Nonce: 1,
		Ep4: endpoint.Append(nil, netip.MustParseAddrPort("10.0.0.7:1")),
		Ep6: endpoint.Append(nil, netip.MustParseAddrPort("[fd00::7]:1"))}
	for i := range 4 {
		reply, targets := r.punchAnswer(p, relay, nil, time.Now())
		if len(reply.Ep4) == 0 || len(reply.Ep6) == 0 || len(targets) != 2 {
			t.Fatalf("answer %+v targets %+v", reply, targets)
		}
		if targets[0].count+targets[1].count > punchProbes || targets[0].count != 3 || targets[1].count != 25 {
			t.Fatalf("probe budget %+v", targets)
		}
		err := r.admitPunch(p, targets)
		var remote *protocol.RemoteError
		if i < 3 && err != nil {
			t.Fatalf("dual-stack punch %d refused: %v", i, err)
		}
		if i == 3 && (!errors.As(err, &remote) || remote.Code != wire.Error_BUSY || remote.RetryAfter == 0) {
			t.Fatalf("fourth punch towards one host: %v", err)
		}
	}
}

// §9.5 Class and family: both sides symmetric in the seen family declines it.
func TestPunchDeclinesSymmetricPair(t *testing.T) {
	r := testRelay()
	r.observe.adoptForTest(false, State{Class: Symmetric, Address: netip.MustParseAddr("10.0.0.5")})
	p := &wire.Punch{PeerId: make([]byte, 16), Seen: 1, Nat: uint32(Symmetric),
		Ep4: endpoint.Append(nil, netip.MustParseAddrPort("10.0.0.7:1"))}
	if reply, targets := r.punchAnswer(p, netip.MustParseAddrPort("10.0.0.9:1"), nil, time.Now()); len(reply.Ep4) != 0 || len(targets) != 0 {
		t.Fatalf("symmetric pair not declined: %+v", reply)
	}
}
