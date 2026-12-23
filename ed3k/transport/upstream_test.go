package transport

import (
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	quic "mymule/ed3k/third_party/gen/quic"
	"mymule/ed3k/third_party/gen/quic/qlog"
	"mymule/ed3k/third_party/gen/quic/qlogwriter"
	tls "mymule/ed3k/third_party/gen/tls"
)

// These tests pin what the profile of §4.1 needs from the vendored quic-go
// and may change with an update of it.

// eventsOf returns the events recorded by the connections of one side.
func (c *qlogCollector) eventsOf(isClient bool) []qlogwriter.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	var events []qlogwriter.Event
	for _, m := range c.traces {
		if m.isClient == isClient {
			m.mu.Lock()
			events = append(events, m.events...)
			m.mu.Unlock()
		}
	}
	return events
}

func (c *qlogCollector) newTokensSent() (n int) {
	for _, e := range c.eventsOf(false) {
		if p, ok := e.(qlog.PacketSent); ok {
			for _, f := range p.Frames {
				if _, ok := f.Frame.(*qlog.NewTokenFrame); ok {
					n++
				}
			}
		}
	}
	return n
}

// clientHelloSpan returns the length of the client's Initial CRYPTO stream
// (its ClientHello), how much of it the first Initial packet carried, and
// the size of the largest Initial packet.
func (c *qlogCollector) clientHelloSpan() (total, first int64, largest int) {
	seen := false
	for _, e := range c.eventsOf(true) {
		p, ok := e.(qlog.PacketSent)
		if !ok || p.Header.PacketType != qlog.PacketTypeInitial {
			continue
		}
		largest = max(largest, p.Raw.Length)
		var here int64
		for _, f := range p.Frames {
			if cf, ok := f.Frame.(*qlog.CryptoFrame); ok {
				total = max(total, cf.Offset+cf.Length)
				here += cf.Length
			}
		}
		if !seen {
			first, seen = here, true
		}
	}
	return total, first, largest
}

// TestClientHelloFitsOneInitial: the whole ClientHello travels in the first
// Initial, whose datagram is not above the 1,200 bytes §4.4 is written for,
// also when it is repeated with a Retry token. The control makes the
// ClientHello too long for one Initial.
func TestClientHelloFitsOneInitial(t *testing.T) {
	for _, tc := range []struct {
		name        string
		retry, long bool
	}{{"plain", false, false}, {"retry", true, false}, {"control: long ClientHello", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			var ql qlogCollector
			setHooks(t, func(_ bool, c *quic.Config) { c.Tracer = ql.tracer }, func(isClient bool, c *tls.Config) {
				if isClient && tc.long {
					for i := range 8 {
						c.NextProtos = append(c.NextProtos, strings.Repeat(string(rune('a'+i)), 200))
					}
				}
			}, nil)
			srv := newNode(t, Config{RequireRetry: tc.retry})
			cli := newNode(t, Config{})
			dialAccept(t, cli.tr, srv)
			total, first, largest := ql.clientHelloSpan()
			t.Logf("ClientHello %d bytes, %d in the first Initial, largest Initial %d bytes", total, first, largest)
			if total == 0 || largest > initialPacketSize {
				t.Fatalf("ClientHello of %d bytes, largest Initial %d bytes", total, largest)
			}
			if fits := first == total; fits == tc.long {
				t.Fatalf("first Initial carried %d of the ClientHello's %d bytes", first, total)
			}
			if !tc.retry {
				return
			}
			// Every Initial after the Retry has the token; one with CRYPTO
			// data must carry the whole ClientHello.
			gotRetry, repeated := false, 0
			for _, e := range ql.eventsOf(true) {
				if p, ok := e.(qlog.PacketReceived); ok && p.Header.PacketType == qlog.PacketTypeRetry {
					gotRetry = true
				}
				p, ok := e.(qlog.PacketSent)
				if !ok || !gotRetry || p.Header.PacketType != qlog.PacketTypeInitial {
					continue
				}
				for _, f := range p.Frames {
					if cf, ok := f.Frame.(*qlog.CryptoFrame); ok {
						repeated++
						if cf.Offset != 0 || cf.Length != total {
							t.Errorf("Initial with a token carried bytes %d+%d of %d", cf.Offset, cf.Length, total)
						}
					}
				}
			}
			if repeated == 0 {
				t.Error("no ClientHello repeated after the Retry")
			}
		})
	}
}

// TestVersionInformation: both sides send version_information (RFC 9368)
// naming QUIC v1 alone, the only version of §4.1.
func TestVersionInformation(t *testing.T) {
	var ql qlogCollector
	setHooks(t, func(_ bool, c *quic.Config) { c.Tracer = ql.tracer }, nil, nil)
	srv := newNode(t, Config{})
	cli := newNode(t, Config{})
	dialAccept(t, cli.tr, srv)
	for _, isClient := range []bool{true, false} {
		local, remote := ql.params(isClient)
		if len(local) != 1 || len(remote) != 1 {
			t.Fatalf("client=%v: %d local, %d remote parameter sets", isClient, len(local), len(remote))
		}
		for name, p := range map[string]qlog.ParametersSet{"sent": local[0], "received": remote[0]} {
			vi := p.VersionInformation
			if vi == nil || vi.ChosenVersion != quic.Version1 || !slices.Equal(vi.AvailableVersions, []quic.Version{quic.Version1}) {
				t.Errorf("client=%v %s: version_information %+v", isClient, name, vi)
			}
			// Extensions of upstream that the profile does not use.
			if p.EnableResetStreamAt || p.MaxDatagramFrameSize > 0 {
				t.Errorf("client=%v %s: reset_stream_at %v, max_datagram_frame_size %d",
					isClient, name, p.EnableResetStreamAt, p.MaxDatagramFrameSize)
			}
		}
	}
}

// TestCongestionControlIsNotPrague: the experimental Prague controller is
// neither upstream's default nor chosen by our configuration, and every
// connection reports NewReno.
func TestCongestionControlIsNotPrague(t *testing.T) {
	if (&quic.Config{}).CongestionControl != quic.CongestionControlNewReno {
		t.Error("quic-go's default is not NewReno")
	}
	if cc := newQUICConfig().CongestionControl; cc != quic.CongestionControlNewReno {
		t.Errorf("our configuration selects congestion control %v", cc)
	}
	var ql qlogCollector
	setHooks(t, func(_ bool, c *quic.Config) { c.Tracer = ql.tracer }, nil, nil)
	// Without the binding the socket may use ECN, which Prague needs.
	for _, plain := range []bool{false, true} {
		dialAccept(t, newNodeWithMode(t, Config{}, plain).tr, newNodeWithMode(t, Config{}, plain))
	}
	for _, isClient := range []bool{true, false} {
		n := 0
		for _, e := range ql.eventsOf(isClient) {
			if p, ok := e.(qlog.RecoveryParametersSet); ok {
				n++
				if p.CongestionController != "newreno" {
					t.Errorf("client=%v: congestion controller %q", isClient, p.CongestionController)
				}
			}
		}
		if n != 2 {
			t.Errorf("client=%v: %d recovery parameter sets, want 2", isClient, n)
		}
	}
}

// lossyConn drops everything written while drop is set.
type lossyConn struct {
	net.PacketConn
	drop    atomic.Bool
	dropped atomic.Int32
}

func (c *lossyConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.drop.Load() {
		c.dropped.Add(1)
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

// TestLostPingIsStillAnswered: quic-go does not retransmit a lost PING frame
// since v0.67.0. The liveness check of §4.6 needs an answer from a live peer
// all the same: the probe timeout sends another ack-eliciting packet.
func TestLostPingIsStillAnswered(t *testing.T) {
	srv := newNode(t, Config{})
	pc := &lossyConn{PacketConn: newUDP(t)}
	tr, err := NewTransport(pc, newKey(t), Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	c, s := dialAccept(t, tr, srv)
	roundTrip(t, c, s)
	time.Sleep(200 * time.Millisecond) // let delayed ACKs pass

	pc.drop.Store(true)
	baseline := c.qc.Ping()
	ctx := ctxT(t, 10*time.Second)
	wait := func(what string, done func() bool) {
		t.Helper()
		for !done() {
			select {
			case <-ctx.Done():
				t.Fatalf("no %s", what)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	wait("packet dropped", func() bool { return pc.dropped.Load() > 0 })
	pc.drop.Store(false)
	wait("answer after a lost PING", func() bool { return c.qc.ReceivedApplicationPackets() != baseline })
}

// TestNewTokenOnlyWithoutBinding is the control of the NEW_TOKEN check in
// TestBindingValidatesReboundRoute: the plain profile keeps upstream's token.
func TestNewTokenOnlyWithoutBinding(t *testing.T) {
	for _, plain := range []bool{true, false} {
		var ql qlogCollector
		setHooks(t, func(_ bool, c *quic.Config) { c.Tracer = ql.tracer }, nil, nil)
		c, s := dialAccept(t, newNodeWithMode(t, Config{}, plain).tr, newNodeWithMode(t, Config{}, plain))
		roundTrip(t, c, s)
		if got := ql.newTokensSent() > 0; got != plain {
			t.Errorf("plain=%v: NEW_TOKEN sent=%v", plain, got)
		}
	}
}
