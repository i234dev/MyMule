package node

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		if _, err := n.fetchVia(t.Context(), SeedSource{url, make(ed25519.PublicKey, 32)}, nil); err == nil {
			t.Fatal(url)
		}
	}
	ip := netip.MustParseAddr("127.0.0.1")
	n.socket.mu.Lock()
	n.socket.sent[n.socket.host(ip)] = time.Now()
	n.socket.mu.Unlock()
	if n.socket.fresh(ip, time.Now()) {
		t.Fatal("outbound NAT mapping used as evidence")
	}
}

// Review K11: at most 200 saved contacts in all, from both families.
func TestSavedContactsInAll(t *testing.T) {
	var families [2][]kad.Contact
	for i := range 300 {
		families[0] = append(families[0], kad.Contact{ID: kad.ID{0, byte(i), byte(i >> 8)}})
		families[1] = append(families[1], kad.Contact{ID: kad.ID{1, byte(i), byte(i >> 8)}})
	}
	saved := pickSaved(families)
	v6 := 0
	for _, c := range saved {
		v6 += int(c.ID[0])
	}
	if len(saved) != 200 || v6 != 100 {
		t.Fatal(len(saved), v6)
	}
}

// Review K11: node lists are fetched while the table holds fewer than 10
// contacts, also when a seed authenticated.
func TestFetchBelowTenContacts(t *testing.T) {
	n, _ := testNode(t, false)
	_, seed := testNode(t, true)
	var warnings []error
	d := Discovery{Seeds: []kad.Contact{seed}, Sources: []SeedSource{{"http://example.invalid/", make(ed25519.PublicKey, 32)}}}
	js := joinState{delay: 5 * time.Minute}
	n.firstContact(t.Context(), d, &js, nil, func(err error) {
		if err != nil {
			warnings = append(warnings, err)
		}
	})
	if js.nextFetch.IsZero() || !slices.ContainsFunc(warnings, func(err error) bool { return errors.Is(err, kad.ErrNodeFile) }) {
		t.Fatal("no fetch with fewer than 10 contacts", warnings)
	}
}

// Review K11: node list fetches follow the user's proxy.
func TestFetchFollowsProxy(t *testing.T) {
	n, _ := testNode(t, false)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		got <- line
	}()
	proxy := func(*http.Request) (*url.URL, error) { return &url.URL{Scheme: "http", Host: ln.Addr().String()}, nil }
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	n.fetchVia(ctx, SeedSource{"https://example.com/nodes.ed3knod", make(ed25519.PublicKey, 32)}, proxy)
	select {
	case line := <-got:
		if !strings.HasPrefix(line, "CONNECT example.com:443") {
			t.Fatal(line)
		}
	case <-ctx.Done():
		t.Fatal("proxy not used")
	}
	if _, err := n.fetchVia(ctx, SeedSource{"https://127.0.0.1/", make(ed25519.PublicKey, 32)}, proxy); err == nil {
		t.Fatal("private target through a proxy")
	}
}

func TestOwnEndpointSkipped(t *testing.T) {
	n, self := testNode(t, true)
	if !n.ownEndpoint(self.Endpoint) || n.ownEndpoint(netip.MustParseAddrPort("127.0.0.1:1")) {
		t.Fatal("own endpoint")
	}
}

// Review K11: a rejoin also dials the seeds of earlier first contacts, as
// one more list, newest first (bootstrap.md §4.1).
func TestRejoinList(t *testing.T) {
	n, _ := testNode(t, false)
	a := kad.Contact{ID: kad.ID{1}, Endpoint: netip.MustParseAddrPort("127.0.0.1:1")}
	b := kad.Contact{ID: kad.ID{2}, Endpoint: netip.MustParseAddrPort("127.0.0.1:2")}
	var js joinState
	js.noteSeeds([2]BootstrapFamily{{Seeds: []kad.Contact{a}}})
	js.noteSeeds([2]BootstrapFamily{{Seeds: []kad.Contact{b, a}}})
	if got := n.rejoinList(&js); !slices.Equal(got, []kad.Contact{a, b}) {
		t.Fatal(got)
	}
}
