package node

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	"mymule/ed3k/kad"
	"mymule/ed3k/transfer"
)

// memory is a staging file.
type memory []byte

func (m memory) ReadAt(p []byte, off int64) (int, error)  { return copy(p, m[off:]), nil }
func (m memory) WriteAt(p []byte, off int64) (int, error) { return copy(m[off:], p), nil }

// §14.2: a peer is dialled by its derived user hash alone and proves its
// node ID; a hash of another node does not reach it. The file then comes from
// a kept tree, and both speed limits see every byte.
func TestConnectHintAndKeptTree(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var sent, received atomic.Int64
	server, contact := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{UploadThrottle: func(n int) { sent.Add(int64(n)) }})
	client, _ := testNodeAt(t, net.IPv4(127, 0, 0, 1), Config{DownloadThrottle: func(n int) { received.Add(int64(n)) }})

	data := bytes.Repeat([]byte("ed3k and eD2K "), 60000)
	indexed, err := transfer.IndexFile(bytes.NewReader(data), int64(len(data)), "f.bin")
	if err != nil {
		t.Fatal(err)
	}
	leaves := indexed.Tree().AppendLeaves(nil)
	kept, err := transfer.OpenShared(bytes.NewReader(data), indexed.Root(), indexed.Size(), "f.bin", indexed.ED2K(), func() (*filehash.Tree, error) {
		return filehash.LoadTree(indexed.Root(), indexed.Size(), leaves)
	})
	if err != nil {
		t.Fatal(err)
	}
	server.Share(kept)

	got, err := client.ConnectHint(ctx, identity.ED2KUserHash(contact.ID), contact.Endpoint)
	if err != nil || got != contact {
		t.Fatal(got, err)
	}
	if again, err := client.ConnectHint(ctx, identity.ED2KUserHash(contact.ID), contact.Endpoint); err != nil || again != contact {
		t.Fatal("second:", again, err)
	}
	dst := make(memory, len(data))
	if err := client.Resume(ctx, []kad.Contact{contact}, indexed.Root(), indexed.Size(), dst, nil); err != nil || !bytes.Equal(dst, data) {
		t.Fatal(err)
	}
	if sent.Load() != int64(len(data)) || received.Load() != int64(len(data)) {
		t.Fatal("limits saw", sent.Load(), received.Load(), "of", len(data))
	}
	if _, err := client.ConnectHint(ctx, [16]byte{1, 2, 3}, contact.Endpoint); !errors.Is(err, ErrNoHint) {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if _, err := client.ConnectHint(short, identity.ED2KUserHash(kad.ID{9}), contact.Endpoint); err == nil {
		t.Fatal("another node's hint accepted")
	}
}
