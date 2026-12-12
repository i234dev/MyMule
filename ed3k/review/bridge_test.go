package review

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	"mymule/ed3k/node"
	"mymule/ed3k/transfer"
)

func start(t *testing.T) (*node.Node, string) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	k, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	n, err := node.Start(pc, k, node.Config{NetworkName: "review"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n, fmt.Sprintf("ed3k:node?id=%x&ep=%s", k.NodeID(), pc.LocalAddr())
}
func TestHybridAPI(t *testing.T) {
	data := bytes.Repeat([]byte("X"), filehash.BlockSize+100)
	remote := bytes.Clone(data)
	file, err := transfer.IndexFile(bytes.NewReader(remote), int64(len(remote)), "f")
	if err != nil {
		t.Fatal(err)
	}
	remote[0] = 0
	server, source := start(t)
	server.Share(file)
	client, _ := start(t)
	var reads atomic.Int32
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "secret" || r.URL.Path != fmt.Sprintf("/api/v1/downloads/%x/stream", file.ED2K()) {
			t.Error("wrong credentials or path")
			w.WriteHeader(401)
			return
		}
		reads.Add(1)
		if r.Header.Get("Range") != "bytes=0-262143" {
			w.WriteHeader(416)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-262143/%d", len(data)))
		w.WriteHeader(206)
		w.Write(data[:filehash.BlockSize])
	}))
	defer legacy.Close()
	dir := t.TempDir()
	const token = "test-review-token-only-123"
	b, err := New(client, Config{dir, token, netip.MustParseAddrPort(legacy.Listener.Addr().String()), "secret", true, 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(b)
	defer httpServer.Close()
	root := file.Root()
	link := fmt.Sprintf("ed3k:file?b3=%s&sz=%d&ed2k=%x&dn=../x", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(root[:]), len(data), file.ED2K())
	payload, _ := json.Marshal(Request{link, []string{source}, true})
	post := func(key, origin string, want int) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), "POST", httpServer.URL+"/api/downloads", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Origin", origin)
		res, err := httpServer.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != want {
			t.Fatalf("status %d: %s", res.StatusCode, body)
		}
	}
	post("wrong", "", 401)
	post(token, "https://invalid.example", 403)
	post(token, httpServer.URL, 200)
	post(token, "", 422)
	got, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("%x", root)))
	if err != nil || !bytes.Equal(got, data) || reads.Load() != 2 {
		t.Fatal("hybrid failed", err, reads.Load())
	}
	if _, err := New(client, Config{dir, strings.Repeat("x", 30), netip.MustParseAddrPort("8.8.8.8:80"), "secret", true, 10}); err == nil {
		t.Fatal("remote API accepted")
	}
}
