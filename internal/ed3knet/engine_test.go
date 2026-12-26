package ed3knet

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mymule/internal/download"
	"mymule/internal/ed2k"
	"mymule/internal/server"
	"mymule/internal/share"
)

type peerNode struct {
	*Engine
	m    *download.Manager
	lib  *share.Library
	dir  string // what it shares, and where its downloads end
	done chan string
}

func fast(t *testing.T) {
	a, b, c, d, f := shareEvery, shareDelay, wantsEvery, retryAfter, findAgain
	shareEvery, shareDelay, wantsEvery, retryAfter, findAgain = 50*time.Millisecond, 200*time.Millisecond, 50*time.Millisecond, 500*time.Millisecond, 500*time.Millisecond
	t.Cleanup(func() { shareEvery, shareDelay, wantsEvery, retryAfter, findAgain = a, b, c, d, f })
}

func startPeer(t *testing.T, files map[string][]byte) *peerNode {
	t.Helper()
	base := t.TempDir()
	p := &peerNode{dir: filepath.Join(base, "share"), done: make(chan string, 4)}
	os.MkdirAll(p.dir, 0o755)
	os.MkdirAll(filepath.Join(base, "temp"), 0o755)
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(p.dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p.lib = share.NewLibrary([]string{p.dir}, filepath.Join(base, "known.json"), nil)
	key, err := LoadKey(filepath.Join(base, "ed3k.key"))
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p.Engine, err = New(Config{Dir: filepath.Join(base, "ed3k"), Key: key, Conn: pc, Nick: "test", Agent: "MyMule test", Library: p.lib,
		Downloads: func() Downloads { return p.m }, UploadSlots: 4, Log: t.Logf, Debug: t.Logf,
		network: "ed3knet-test", address: pc.LocalAddr().(*net.UDPAddr).AddrPort()})
	if err != nil {
		t.Fatal(err)
	}
	p.m = download.NewManager(download.Config{TempDir: filepath.Join(base, "temp"), IncomingDir: p.dir, Library: p.lib,
		ED3KSearch: p.Engine.Search, OnComplete: func(_ ed2k.Hash, _, path string) { p.done <- path }})
	ctx, cancel := context.WithCancel(context.Background())
	go p.lib.Run(ctx, time.Hour)
	go p.Engine.Run(ctx)
	t.Cleanup(func() { cancel(); p.Engine.Wait() })
	return p
}

func wait(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no ", what)
		}
	}
}

// Three MyMules join through links; a file one of them shares is found by a
// search and downloaded by its eD2K hash alone, its BLAKE3 root found on ed3k,
// with no eD2K source: both hashes hold, and the finished file is shared too.
func TestShareSearchDownload(t *testing.T) {
	fast(t)
	big := make([]byte, ed2k.PartSize+3<<20) // two eD2K parts: a hash set is needed
	rand.Read(big)
	small := []byte("a file of a single block")
	a := startPeer(t, map[string][]byte{"Great.Documentary.2026.bin": big, "tiny note.txt": small})
	b, c := startPeer(t, nil), startPeer(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	for _, pair := range [][2]*peerNode{{b, a}, {c, a}, {a, b}, {c, b}, {a, c}, {b, c}} {
		if err := pair[0].AddNode(ctx, pair[1].Status().Link); err != nil {
			t.Fatal(err)
		}
	}
	wait(t, "two files shared", 20*time.Second, func() bool { return a.Status().Shared == 2 })

	for _, f := range a.lib.List() {
		want := map[string][]byte{"Great.Documentary.2026.bin": big, "tiny note.txt": small}[f.FileName()]
		if err := b.m.AddLink(ed2k.Link{Name: f.FileName(), Size: f.FileSize(), Hash: f.FileHash()}); err != nil {
			t.Fatal(err)
		}
		select {
		case path := <-b.done:
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
				t.Fatal("downloaded", len(got), "of", len(want), err)
			}
		case <-ctx.Done():
			t.Fatal("not downloaded: ", f.FileName())
		}
	}
	if b.Status().Received != int64(len(big)+len(small)) || a.Status().Sent < int64(len(big)) {
		t.Fatal("counted", b.Status().Received, a.Status().Sent)
	}
	wait(t, "downloaded files shared", 20*time.Second, func() bool { return b.Status().Shared == 2 })

	res, servers, err := c.m.SearchGlobal(ctx, server.Query{Keywords: "documentary 2026"}, time.Second)
	if err != nil || len(res) != 1 || res[0].Size != uint64(len(big)) || servers != 0 {
		t.Fatal(res, servers, err)
	}
	if res, _, _ := c.m.SearchGlobal(ctx, server.Query{Keywords: "documentary 2026", Extension: "avi"}, time.Second); len(res) != 0 {
		t.Fatal("extension not applied:", res)
	}
}

// A peer seen on eD2K with a derived user hash is a way into the network.
func TestJoinByHint(t *testing.T) {
	fast(t)
	a, b := startPeer(t, nil), startPeer(t, nil)
	ep := netip.MustParseAddrPort(a.node.Addr().String())
	b.Hint(ep.Addr(), ep.Port(), ed2k.Hash{1, 2, 3}) // an ordinary eMule
	b.Hint(ep.Addr(), ep.Port(), UserHash(a.cfg.Key))
	wait(t, "contact", 20*time.Second, func() bool { return b.Status().Contacts > 0 })
	if !strings.HasPrefix(b.Status().Link, "ed3k:node?id=") {
		t.Fatal(b.Status().Link)
	}
}

// The tree of a file is kept: after a restart it is shared without reading
// the file, and a damaged one is made again.
func TestKeptTrees(t *testing.T) {
	fast(t)
	data := make([]byte, 700<<10)
	rand.Read(data)
	p := startPeer(t, map[string][]byte{"f.bin": data})
	wait(t, "file shared", 20*time.Second, func() bool { return p.Status().Shared == 1 })
	f := p.lib.List()[0]
	path := p.treePath(f)
	root, err := readRoot(path, uint64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	reader := libraryFile{p.lib, f.FileHash()}
	if tree, err := readTree(path, reader, root, uint64(len(data))); err != nil || tree.Root() != root {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	b[treeHeader+3] ^= 1
	os.WriteFile(path, b, 0o600)
	if _, err := readTree(path, reader, root, uint64(len(data))); err == nil {
		t.Fatal("damaged tree taken")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("damaged tree kept")
	}
	if _, err := readRoot(path, uint64(len(data))); err == nil {
		t.Fatal("root of no file")
	}
}
