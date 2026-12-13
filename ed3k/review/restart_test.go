package review

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/kad"
	"mymule/ed3k/node"
	"mymule/ed3k/transfer"
)

// TestPrivateReview restarts the index on a different port, so the sender
// cannot refresh its announcements. The client starts with no source links.
func TestPrivateReview(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			start := func(key *identity.NodeKey, cfg node.Config) (*node.Node, kad.Contact, func()) {
				t.Helper()
				if key == nil {
					var err error
					key, err = identity.GenerateNodeKey()
					if err != nil {
						t.Fatal(err)
					}
				}
				pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
				if err != nil {
					if ip == "::1" {
						t.Skipf("IPv6 unavailable: %v", err)
					}
					t.Fatal(err)
				}
				addr := pc.LocalAddr().(*net.UDPAddr).AddrPort()
				addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
				cfg.NetworkName = "private-review"
				if cfg.Index {
					if addr.Addr().Is6() {
						cfg.Address6 = addr
					} else {
						cfg.Address4 = addr
					}
				}
				n, err := node.Start(pc, key, cfg)
				if err != nil {
					pc.Close()
					t.Fatal(err)
				}
				closed := false
				stop := func() {
					if !closed {
						closed = true
						if err := n.Close(); err != nil {
							t.Error(err)
						}
						pc.Close()
					}
				}
				t.Cleanup(stop)
				return n, kad.Contact{ID: key.NodeID(), Endpoint: addr}, stop
			}
			key, err := identity.GenerateNodeKey()
			if err != nil {
				t.Fatal(err)
			}
			cfg := node.Config{Index: true, IndexPath: filepath.Join(t.TempDir(), "index.dat")}
			_, index, stop := start(key, cfg)
			sender, _, _ := start(nil, node.Config{Indexes: []kad.Contact{index}})
			data := make([]byte, 5_000_000)
			rand.Read(data)
			file, err := transfer.IndexFile(bytes.NewReader(data), int64(len(data)), "Prueba Revisión.bin")
			if err != nil {
				t.Fatal(err)
			}
			sender.Share(file)
			if err = sender.Announce(ctx, file.Root()); err != nil {
				t.Fatal(err)
			}
			if err = sender.PublishName(ctx, file.Root()); err != nil {
				t.Fatal(err)
			}
			stop()
			_, index, _ = start(key, cfg)
			downloader, _, _ := start(nil, node.Config{Indexes: []kad.Contact{index}})
			dir := t.TempDir()
			const token = "test-review-token-only-123"
			bridge, err := New(downloader, Config{Directory: dir, Token: token, Named: true, MaxSize: 10_000_000})
			if err != nil {
				t.Fatal(err)
			}
			web := httptest.NewServer(bridge)
			defer web.Close()
			call := func(path string, body []byte, result any) {
				t.Helper()
				method := http.MethodGet
				if body != nil {
					method = http.MethodPost
				}
				req, err := http.NewRequestWithContext(ctx, method, web.URL+path, bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+token)
				resp, err := web.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != 200 {
					t.Fatal(path, resp.Status)
				}
				if err = json.NewDecoder(resp.Body).Decode(result); err != nil {
					t.Fatal(err)
				}
			}
			var hits []hit
			call("/api/search?q=PRUEBA+revisi%C3%B3n", nil, &hits)
			if len(hits) != 1 || hits[0].Name != "Prueba Revisión.bin" || hits[0].Size != file.Size() {
				t.Fatal(hits)
			}
			request, _ := json.Marshal(Request{File: hits[0].Link})
			var result Result
			call("/api/downloads", request, &result)
			if result.Path != fmt.Sprintf("%x", file.Root()) || result.ED2K != fmt.Sprintf("%x", file.ED2K()) || result.AliasMismatch {
				t.Fatal(result)
			}
			got, err := os.ReadFile(filepath.Join(dir, result.Path))
			if err != nil || !bytes.Equal(got, data) {
				t.Fatal("download mismatch", err)
			}
		})
	}
}
