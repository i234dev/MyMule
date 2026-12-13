package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mymule/internal/download"
	"mymule/internal/prefs"
	"mymule/internal/proto"
	"mymule/internal/server"
)

func TestDefaultServerListUsesHTTPS(t *testing.T) {
	for _, u := range defaultServerMetURLs {
		if !strings.HasPrefix(u, "https://") {
			t.Errorf("default server list %s is not HTTPS", u)
		}
	}
}

// serverMet builds a server.met holding the given ip:port pairs.
func serverMet(entries ...server.Info) []byte {
	var w proto.Writer
	w.U8(0x0E)
	w.U32(uint32(len(entries)))
	for _, s := range entries {
		w.U32(server.IPToU32(s.IP))
		w.U16(s.Port)
		w.U32(0)
	}
	return w.B
}

func info(ip string, port uint16) server.Info {
	return server.Info{IP: net.ParseIP(ip).To4(), Port: port}
}

func TestFetchedServerListIsFiltered(t *testing.T) {
	met := serverMet(
		info("11.0.0.1", 4661),    // fine
		info("11.0.0.1", 4661),    // repeated
		info("127.0.0.1", 4661),   // this machine
		info("192.168.1.1", 4661), // the user's LAN
		info("10.0.0.1", 4661),    // private
		info("11.0.0.2", 0),       // no port
		info("224.0.0.1", 4661),   // multicast
		info("11.0.0.3", 4242),    // fine
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(met) }))
	defer srv.Close()
	old := serverListClient
	serverListClient = &http.Client{Transport: srv.Client().Transport, CheckRedirect: old.CheckRedirect}
	defer func() { serverListClient = old }()

	list, err := fetchServerMet(srv.URL + "/server.met")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range list {
		got = append(got, s.Addr())
	}
	if strings.Join(got, " ") != "11.0.0.1:4661 11.0.0.3:4242" {
		t.Fatalf("kept %v", got)
	}

	var many []server.Info
	for i := 0; i < maxFetchedServers+50; i++ {
		many = append(many, server.Info{IP: net.IPv4(11, 1, byte(i>>8), byte(i)), Port: 4661})
	}
	if n := len(usableServers(many)); n != maxFetchedServers {
		t.Fatalf("kept %d servers, want %d", n, maxFetchedServers)
	}
}

// A redirect from HTTPS to plain HTTP is refused.
func TestServerListRefusesHTTPDowngrade(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(serverMet(info("11.0.0.9", 4661)))
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/server.met", http.StatusFound)
	}))
	defer tlsSrv.Close()
	old := serverListClient
	serverListClient = &http.Client{Transport: tlsSrv.Client().Transport, CheckRedirect: old.CheckRedirect}
	defer func() { serverListClient = old }()

	if _, err := fetchServerMet(tlsSrv.URL + "/server.met"); err == nil {
		t.Fatal("followed a redirect from HTTPS to HTTP")
	}
}

// Slow clients must not be able to hold API connections open for ever.
func TestHTTPServerTimeouts(t *testing.T) {
	hs := newHTTPServer(http.NotFoundHandler())
	if hs.ReadHeaderTimeout <= 0 || hs.ReadTimeout <= 0 || hs.WriteTimeout <= 0 || hs.IdleTimeout <= 0 {
		t.Fatalf("missing timeouts: %+v", hs)
	}
	if hs.WriteTimeout < 60*time.Second {
		t.Fatalf("write timeout %v leaves no room for a 45 s search", hs.WriteTimeout)
	}
}

func TestRotateLog(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "mymule.log")
	os.WriteFile(p, make([]byte, 100), 0o600)
	rotateLog(p, 1000)
	if _, err := os.Stat(p + ".1"); err == nil {
		t.Fatal("small log rotated")
	}
	os.WriteFile(p, make([]byte, 2000), 0o600)
	rotateLog(p, 1000)
	if st, err := os.Stat(p + ".1"); err != nil || st.Size() != 2000 {
		t.Fatal("big log not kept as .1")
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("old log still in place")
	}
}

// A server that stops answering searches: kept (with a warning) when the
// user chose it, otherwise replaced by the best other known server.
func TestSilentServerPolicy(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYMULE_HOME", home)
	list := []server.Info{info("11.0.0.1", 4661), info("11.0.0.2", 4661)}
	list[1].Users = 5000 // the better one
	if err := saveServers(list); err != nil {
		t.Fatal(err)
	}
	newEngine := func(preferred string) *engine {
		ps := prefs.Open(filepath.Join(t.TempDir(), "preferences.json"), t.TempDir())
		if preferred != "" {
			p := ps.Get()
			p.Server = preferred
			if err := ps.Set(p); err != nil {
				t.Fatal(err)
			}
		}
		return &engine{Manager: download.NewManager(download.Config{}), prefs: ps}
	}

	e := newEngine("11.0.0.1:4661")
	e.silentServer("11.0.0.1:4661", "")
	if e.next != "" {
		t.Fatalf("switched away from the user's chosen server, to %s", e.next)
	}
	e = newEngine("")
	e.silentServer("11.0.0.2:4661", "11.0.0.2:4661") // chosen in mymule.conf
	if e.next != "" {
		t.Fatalf("switched away from the server set in mymule.conf, to %s", e.next)
	}
	e = newEngine("")
	e.silentServer("11.0.0.2:4661", "")
	if e.next != "11.0.0.1:4661" {
		t.Fatalf("switched to %q, want the other server", e.next)
	}
}

type listTransport func(*http.Request) (*http.Response, error)

func (f listTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestExclusiveServerList(t *testing.T) {
	t.Setenv("MYMULE_HOME", t.TempDir())
	old, client := settings, serverListClient
	defer func() { settings, serverListClient = old, client }()
	a, b, c := info("11.0.0.1", 4661), info("11.0.0.2", 4661), info("11.0.0.3", 4661)
	if err := saveServers([]server.Info{a}); err != nil {
		t.Fatal(err)
	}
	settings.EMuleSecurityOnly = true
	check := func(want ...server.Info) {
		t.Helper()
		got, err := loadServers()
		if err != nil || len(got) != len(want) {
			t.Fatalf("got %v, %v; want %v", got, err, want)
		}
		for i, s := range want {
			if s.Addr() != got[i].Addr() || s.Fails != got[i].Fails {
				t.Fatalf("unexpected server %v (%d failures)", got[i], got[i].Fails)
			}
		}
	}
	check()
	if err := cmdServers([]string{"add", a.Addr()}); err == nil {
		t.Fatal("manual addition allowed")
	}
	data := serverMet(a, b)
	redirect := false
	serverListClient = &http.Client{CheckRedirect: client.CheckRedirect, Transport: listTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != securityListURL {
			t.Fatalf("unexpected URL %s", req.URL)
		}
		r := &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}
		if redirect {
			r.StatusCode = 302
			r.Header = http.Header{"Location": {"https://example.org/server.met"}}
		}
		return r, nil
	})}
	if err := cmdServers([]string{"update", "https://example.org/server.met"}); err == nil {
		t.Fatal("other source allowed")
	}
	refresh := func(want int) {
		t.Helper()
		total, added, err := updateServerList(defaultServerMetURLs, t.Logf)
		if want < 0 {
			if err == nil {
				t.Fatal("expected update failure")
			}
		} else if err != nil || added != want || total != 2 {
			t.Fatalf("update: %d total, %d added, %v", total, added, err)
		}
	}
	redirect = true
	refresh(-1)
	check()
	redirect = false
	refresh(2)
	check(a, b)
	updateServerStats(b, false)
	b.Fails++
	data = serverMet(b, c)
	refresh(1)
	check(b, c)
	for _, data = range [][]byte{nil, serverMet(), serverMet(info("127.0.0.1", 4661)), serverMet(a, c)[:16]} {
		refresh(-1)
		check(b, c)
	}
	var fs flag.FlagSet
	flags := addConnFlags(&fs)
	for _, addr := range []string{a.Addr(), "11.0.0.2:4662"} {
		if _, err := flags.connectTo(context.Background(), server.Config{}, addr, false); err == nil || !strings.Contains(err.Error(), "not on") {
			t.Fatalf("direct connection: %v", err)
		}
	}
	settings.EMuleSecurityOnly = false
	check(a)
}
