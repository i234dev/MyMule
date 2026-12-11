// Added by the ed3k fork (not upstream Go); distributed under the same
// license as the rest of this package, found in the LICENSE file.

// ed3k TLS-005 tests: no resumption and no 0-RTT with raw public keys.

package tls

import (
	"context"
	"crypto/ed25519"
	"sync/atomic"
	"testing"
)

// rpkCountingCache is a ClientSessionCache counting its calls.
type rpkCountingCache struct {
	ClientSessionCache
	gets, puts atomic.Int32
}

func (c *rpkCountingCache) Get(k string) (*ClientSessionState, bool) {
	c.gets.Add(1)
	return c.ClientSessionCache.Get(k)
}

func (c *rpkCountingCache) Put(k string, cs *ClientSessionState) {
	c.puts.Add(1)
	c.ClientSessionCache.Put(k, cs)
}

// rpkTicketCounters makes serverConfig count ticket issuance and use.
func rpkTicketCounters(serverConfig *Config) (wraps, unwraps *atomic.Int32) {
	wraps, unwraps = new(atomic.Int32), new(atomic.Int32)
	serverConfig.WrapSession = func(cs ConnectionState, ss *SessionState) ([]byte, error) {
		wraps.Add(1)
		return serverConfig.EncryptTicket(cs, ss)
	}
	serverConfig.UnwrapSession = func(identity []byte, cs ConnectionState) (*SessionState, error) {
		unwraps.Add(1)
		return serverConfig.DecryptTicket(identity, cs)
	}
	return
}

// TestRPKNoResumption: with a session cache on the client and tickets
// enabled on the server, two handshakes are both full handshakes, no ticket
// is issued and the cache is never touched.
func TestRPKNoResumption(t *testing.T) {
	ck, sk := rpkNewKey(t), rpkNewKey(t)
	var cn, sn atomic.Int32
	cache := &rpkCountingCache{ClientSessionCache: NewLRUClientSessionCache(4)}
	cc := rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn))
	cc.ClientSessionCache = cache
	sc := rpkTestConfig(sk, rpkExpect(ck.Public().(ed25519.PublicKey), &sn))
	wraps, unwraps := rpkTicketCounters(sc)
	for i := range 2 {
		res := rpkRun(t, cc, sc)
		if res.clientErr != nil || res.serverErr != nil {
			t.Fatalf("handshake %d: client %v, server %v", i, res.clientErr, res.serverErr)
		}
		if res.client.DidResume || res.server.DidResume || res.client.PeerRawPublicKey == nil || res.server.PeerRawPublicKey == nil {
			t.Errorf("handshake %d: resumed %v/%v, keys %x/%x", i, res.client.DidResume, res.server.DidResume,
				res.client.PeerRawPublicKey, res.server.PeerRawPublicKey)
		}
	}
	if wraps.Load() != 0 || unwraps.Load() != 0 || cache.gets.Load() != 0 || cache.puts.Load() != 0 {
		t.Errorf("tickets issued %d, opened %d; cache gets %d, puts %d", wraps.Load(), unwraps.Load(),
			cache.gets.Load(), cache.puts.Load())
	}
	if cn.Load() != 2 || sn.Load() != 2 {
		t.Errorf("Verify calls client %d server %d, want 2 and 2", cn.Load(), sn.Load())
	}
}

// TestRPKClientHelloWithSessionCache: a session cache does not make the
// client offer PSK, psk_key_exchange_modes, early_data or session_ticket.
func TestRPKClientHelloWithSessionCache(t *testing.T) {
	ck, sk := rpkNewKey(t), rpkNewKey(t)
	var cn atomic.Int32
	cc := rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn))
	cc.ServerName = "host.example"
	cc.ClientSessionCache = NewLRUClientSessionCache(1)
	rpkCheckClientHelloOnTheWire(t, rpkCaptureClientHello(t, cc))
}

// TestRPKServerIgnoresOfferedPSK: a client offering a PSK gets a full
// handshake; the server does not even try to open the ticket.
func TestRPKServerIgnoresOfferedPSK(t *testing.T) {
	rpkSetHook(t, &testingOnlyRPKModifyClientHello, func(m *clientHelloMsg) {
		m.pskModes = []uint8{pskModeDHE}
		m.pskIdentities = []pskIdentity{{label: []byte("not a ticket"), obfuscatedTicketAge: 1}}
		m.pskBinders = [][]byte{make([]byte, 32)}
	})
	ck, sk := rpkNewKey(t), rpkNewKey(t)
	var cn, sn atomic.Int32
	sc := rpkTestConfig(sk, rpkExpect(ck.Public().(ed25519.PublicKey), &sn))
	wraps, unwraps := rpkTicketCounters(sc)
	res := rpkRun(t, rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn)), sc)
	if res.clientErr != nil || res.serverErr != nil {
		t.Fatalf("client %v, server %v", res.clientErr, res.serverErr)
	}
	if res.server.DidResume || res.client.DidResume || !res.server.PeerRawPublicKey.Equal(ck.Public().(ed25519.PublicKey)) {
		t.Errorf("resumed %v/%v, server PeerRawPublicKey %x", res.client.DidResume, res.server.DidResume, res.server.PeerRawPublicKey)
	}
	if unwraps.Load() != 0 || wraps.Load() != 0 || sn.Load() != 1 {
		t.Errorf("ticket opened %d times, issued %d; server Verify calls %d", unwraps.Load(), wraps.Load(), sn.Load())
	}
}

// TestRPKQUICNoResumption: over the QUIC API the server's SendSessionTicket
// (even with EarlyData) issues nothing, and a second connection is a full
// handshake without 0-RTT.
func TestRPKQUICNoResumption(t *testing.T) {
	ck, sk := rpkNewKey(t), rpkNewKey(t)
	var cn, sn atomic.Int32
	cache := &rpkCountingCache{ClientSessionCache: NewLRUClientSessionCache(4)}
	clientConfig := &QUICConfig{TLSConfig: rpkTestConfig(ck, rpkExpect(sk.Public().(ed25519.PublicKey), &cn)), EnableSessionEvents: true}
	clientConfig.TLSConfig.ClientSessionCache = cache
	clientConfig.TLSConfig.ServerName = "cache-key.example"
	serverConfig := &QUICConfig{TLSConfig: rpkTestConfig(sk, rpkExpect(ck.Public().(ed25519.PublicKey), &sn)), EnableSessionEvents: true}
	wraps, unwraps := rpkTicketCounters(serverConfig.TLSConfig)

	onEvent := func(e QUICEvent, src, dst *testQUICConn) bool {
		switch e.Kind {
		case QUICStoreSession, QUICResumeSession, QUICRejectedEarlyData:
			t.Errorf("unexpected event %v", e.Kind)
		}
		return false
	}
	for i := range 2 {
		cli := newTestQUICClient(t, clientConfig)
		cli.conn.SetTransportParameters(nil)
		srv := newTestQUICServer(t, serverConfig)
		srv.conn.SetTransportParameters(nil)
		srv.ticketOpts.EarlyData = true
		if err := runTestQUICConnection(context.Background(), cli, srv, onEvent); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		if err := cli.conn.StoreSession(new(SessionState)); err != nil {
			t.Fatalf("connection %d: storing a session in RPK mode: %v", i, err)
		}
		cs, ss := cli.conn.ConnectionState(), srv.conn.ConnectionState()
		if cs.DidResume || !cs.PeerRawPublicKey.Equal(sk.Public().(ed25519.PublicKey)) ||
			!ss.PeerRawPublicKey.Equal(ck.Public().(ed25519.PublicKey)) {
			t.Errorf("connection %d: resumed %v, keys %x %x", i, cs.DidResume, cs.PeerRawPublicKey, ss.PeerRawPublicKey)
		}
		if cli.writeSecret[QUICEncryptionLevelEarly].secret != nil || srv.readSecret[QUICEncryptionLevelEarly].secret != nil {
			t.Errorf("connection %d: 0-RTT keys installed", i)
		}
	}
	if wraps.Load() != 0 || unwraps.Load() != 0 || cache.gets.Load() != 0 || cache.puts.Load() != 0 {
		t.Errorf("tickets issued %d, opened %d; cache gets %d, puts %d", wraps.Load(), unwraps.Load(),
			cache.gets.Load(), cache.puts.Load())
	}
}
