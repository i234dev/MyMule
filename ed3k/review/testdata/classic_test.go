package integration

import (
	"bytes"
	"encoding/base32"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"mymule/ed3k/identity"
	"mymule/ed3k/node"
	"mymule/ed3k/review"
	"mymule/ed3k/transfer"
	"mymule/internal/api"
	"mymule/internal/download"
	"mymule/internal/ed2k"
)

func peer(t *testing.T) (*node.Node, string) {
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
	n, err := node.Start(pc, k, node.Config{NetworkName: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n, fmt.Sprintf("ed3k:node?id=%x&ep=%s", k.NodeID(), pc.LocalAddr())
}

func TestClassicPartialDownload(t *testing.T) {
	data := make([]byte, ed2k.PartSize+5000)
	for i := range data {
		data[i] = byte(i*7 + i>>11)
	}
	hash, err := ed2k.HashReader(bytes.NewReader(data), nil)
	if err != nil {
		t.Fatal(err)
	}
	link := ed2k.Link{Name: "sample", Size: int64(len(data)), Hash: hash.Root}
	partial, err := download.Create(t.TempDir(), link)
	if err != nil {
		t.Fatal(err)
	}
	partial.SetHashSet(hash.Parts)
	for {
		blocks := partial.Reserve("peer:1", []bool{true, false}, 1)
		if len(blocks) == 0 {
			break
		}
		b := blocks[0]
		if _, err := partial.Write("peer:1", b.Start, data[b.Start:b.End]); err != nil {
			t.Fatal(err)
		}
	}
	m := download.NewManager(download.Config{TempDir: t.TempDir()})
	m.Add(partial)
	t.Cleanup(func() { m.Cancel(link.Hash) })
	const key = "local-test-api-key-0123456789"
	classic := httptest.NewServer(api.NewREST(m, key, "test"))
	defer classic.Close()
	server, source := peer(t)
	client, _ := peer(t)
	remote := bytes.Clone(data)
	shared, err := transfer.IndexFile(bytes.NewReader(remote), int64(len(remote)), link.Name)
	if err != nil {
		t.Fatal(err)
	}
	if shared.ED2K() != [16]byte(hash.Root) {
		t.Fatal("different eD2K aliases")
	}
	// Success requires bytes from both processes. The first block cannot be
	// downloaded from the ed3k peer. The final block is missing from MyMule.
	remote[0] ^= 1
	server.Share(shared)
	dir := t.TempDir()
	bridge, err := review.New(client, review.Config{Directory: dir, Token: "classic-test-review-token", MyMule: netip.MustParseAddrPort(classic.Listener.Addr().String()), APIKey: key, Named: true, MaxSize: 1 << 25})
	if err != nil {
		t.Fatal(err)
	}
	root := shared.Root()
	req := review.Request{File: fmt.Sprintf("ed3k:file?b3=%s&sz=%d&ed2k=%x", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(root[:]), len(data), shared.ED2K()), Sources: []string{source}, Hybrid: true}
	result, err := bridge.Fetch(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, result.Path))
	if err != nil || result.AliasMismatch || !bytes.Equal(got, data) {
		t.Fatal("mixed download differs", err)
	}
}
