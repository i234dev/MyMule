package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// RFC 8032 test keys and their spec node IDs, as in interop/run-case.sh.
const (
	seed1 = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	pub1  = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	node1 = "cf617f4479e97358c9d31741900a90ae"
	seed2 = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
	pub2  = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
	node2 = "017da93e9fc9e3079a462d8b461dfc9b"
)

type result struct {
	status int
	rep    report
}

func readReport(t *testing.T, path string) report {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var r report
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// runPair runs a server and a client of the given transport ("tls" or
// "quic") in process, the server with seed1, the client with seed2.
func runPair(t *testing.T, kind, clientExpect string) (srv, cli result) {
	t.Helper()
	dir := t.TempDir()
	k1, k2 := filepath.Join(dir, "1.seed"), filepath.Join(dir, "2.seed")
	os.WriteFile(k1, []byte(seed1+"\n"), 0o600)
	raw2 := make([]byte, 32)
	for i := range raw2 {
		raw2[i] = unhex(seed2[2*i : 2*i+2])
	}
	os.WriteFile(k2, raw2, 0o600) // the raw form
	sr, cr := filepath.Join(dir, "s.json"), filepath.Join(dir, "c.json")

	pr, pw := io.Pipe()
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"-mode", kind + "-server", "-addr", "127.0.0.1:0", "-key", k1,
			"-expect-pub", pub2, "-report", sr}, pw, io.Discard)
		pw.Close()
	}()
	line, err := bufio.NewReader(pr).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "listening ") {
		t.Fatalf("server said %q, %v", line, err)
	}
	go io.Copy(io.Discard, pr)
	addr := strings.TrimSpace(strings.TrimPrefix(line, "listening "))
	cs := run([]string{"-mode", kind + "-client", "-addr", addr, "-key", k2,
		"-expect-pub", clientExpect, "-report", cr}, io.Discard, io.Discard)
	var ss int
	select {
	case ss = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("server did not exit")
	}
	return result{ss, readReport(t, sr)}, result{cs, readReport(t, cr)}
}

func unhex(s string) byte {
	var b byte
	for _, c := range []byte(s) {
		b <<= 4
		switch {
		case c >= '0' && c <= '9':
			b |= c - '0'
		default:
			b |= c - 'a' + 10
		}
	}
	return b
}

// TestPositive: both sides report the negotiated profile and the other's
// RFC 8032 key and spec node ID (README "positive run").
func TestPositive(t *testing.T) {
	for _, kind := range []string{"tls", "quic"} {
		t.Run(kind, func(t *testing.T) {
			srv, cli := runPair(t, kind, pub1)
			for _, x := range []struct {
				name      string
				r         result
				pub, node string
			}{{"server", srv, pub2, node2}, {"client", cli, pub1, node1}} {
				r := x.r.rep
				if r.ALPN != "ed3k/1" || r.Curve != "X25519" || !strings.Contains(r.Version, "1.3") {
					t.Errorf("%s: alpn %q curve %q version %q", x.name, r.ALPN, r.Curve, r.Version)
				}
				if r.PeerPub != x.pub || r.PeerNodeID != x.node {
					t.Errorf("%s: peer %s / %s", x.name, r.PeerPub, r.PeerNodeID)
				}
				if len(r.Inferred) != 2 {
					t.Errorf("%s: inferred %v, want both cert types", x.name, r.Inferred)
				}
				if !r.OK || r.Error != "" || x.r.status != 0 || r.CertTypeServer != "rpk" || r.CertTypeClient != "rpk" {
					t.Errorf("%s: status %d, report %+v", x.name, x.r.status, r)
				}
			}
		})
	}
}

// TestWrongKey: the client expects a key that is not the server's (its own):
// both fail, and the server never received the client's key.
func TestWrongKey(t *testing.T) {
	for _, kind := range []string{"tls", "quic"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "quic" && !plainPeerTransport {
				t.Skip("the standalone TLS wrong-key case uses the ed3k_interop build")
			}
			srv, cli := runPair(t, kind, pub2)
			for _, r := range []result{srv, cli} {
				if r.rep.OK || r.status == 0 || r.rep.Error == "" {
					t.Errorf("status %d report %+v", r.status, r.rep)
				}
			}
			if srv.rep.PeerPub != "" {
				t.Errorf("server learned the client's key %s", srv.rep.PeerPub)
			}
			if !strings.Contains(cli.rep.Error, "expected") {
				t.Errorf("client error %q", cli.rep.Error)
			}
			t.Logf("server: %s", srv.rep.Error)
			t.Logf("client: %s", cli.rep.Error)
		})
	}
}

func TestParseSeed(t *testing.T) {
	want := bytes.Repeat([]byte{0xab}, 32)
	for _, in := range []string{
		strings.Repeat("ab", 32), strings.Repeat("AB", 32) + "\n", strings.Repeat("ab", 32) + " \r\n\t",
		string(want),
	} {
		got, err := parseSeed([]byte(in))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%q: %x %v", in, got, err)
		}
	}
	for _, in := range []string{"", " " + strings.Repeat("ab", 32), strings.Repeat("ab", 31), strings.Repeat("zz", 32), strings.Repeat("ab", 33), string(want) + "\n"} {
		if _, err := parseSeed([]byte(in)); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

// FuzzParseSeed: never panics; anything accepted is 32 bytes and comes from
// either the raw form or 64 hex digits plus trailing white space.
func FuzzParseSeed(f *testing.F) {
	f.Add([]byte(seed1))
	f.Add([]byte(seed1 + "\n"))
	f.Add(bytes.Repeat([]byte{0}, 32))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		seed, err := parseSeed(data)
		if err != nil {
			return
		}
		if len(seed) != 32 {
			t.Fatalf("seed of %d bytes", len(seed))
		}
		if len(data) != 32 && len(bytes.TrimRight(data, " \t\r\n\v\f")) != 64 {
			t.Fatalf("accepted %q", data)
		}
	})
}
