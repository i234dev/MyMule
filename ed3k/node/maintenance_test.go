package node

import (
	"crypto/ed25519"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/kad"
)

func TestCacheIsNotRoutingAuthority(t *testing.T) {
	n, _ := testNode(t, false)
	_, seed := testNode(t, true)
	path := filepath.Join(t.TempDir(), "contacts")
	s := snapshot{identity.H("ed3k v1 net", []byte(n.config.NetworkName)), time.Now(), []kad.Contact{seed}}
	write := func() {
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	peers, err := n.readCache(path)
	if err != nil || len(peers) != 1 || peers[0] != seed || len(n.routing.Table(false).Closest(n.id, 10)) != 0 {
		t.Fatal(peers, err)
	}
	s.Saved = time.Now().Add(-31 * 24 * time.Hour)
	write()
	if _, err = n.readCache(path); err == nil {
		t.Fatal("expired cache accepted")
	}
	s.Saved = time.Now()
	s.Network[0] ^= 1
	write()
	if _, err = n.readCache(path); err == nil {
		t.Fatal("network mismatch accepted")
	}
}
func TestRejectUnsafeSeed(t *testing.T) {
	n, _ := testNode(t, false)
	for _, url := range []string{"http://127.0.0.1/", "https://user@127.0.0.1", "https://127.0.0.1/", "https://[::1]/"} {
		if _, err := n.fetch(t.Context(), SeedSource{url, make(ed25519.PublicKey, 32)}); err == nil {
			t.Fatal(url)
		}
	}
	ip := netip.MustParseAddr("127.0.0.1")
	n.socket.mu.Lock()
	n.socket.sent[host(ip)] = time.Now()
	n.socket.mu.Unlock()
	if n.socket.fresh(ip, time.Now()) {
		t.Fatal("outbound NAT mapping used as evidence")
	}
}
