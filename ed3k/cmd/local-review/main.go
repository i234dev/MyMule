//go:build ed3k_review

// Local source-review harness. Excluded from default builds and releases.
package main

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/link"
	"mymule/ed3k/node"
	"mymule/ed3k/review"
	"mymule/ed3k/transfer"
)

type settings struct {
	PublishNames bool
	// Index runs an index node (§11), off by default; Leaf opts out of
	// the ROUTER role a node takes by default while open (§2).
	Index     bool
	Leaf      bool
	Indexes   []string
	Share     []string
	Directory string
	Network   string
	Bind      netip.Addr
	TCPPort   uint16
	KadPort   uint16
	WebPort   uint16
	MyMule    netip.AddrPort
	Sources   []node.SeedSource
	MaxBytes  uint64
}

func run(ctx context.Context) error {
	var c settings
	dec := json.NewDecoder(os.Stdin)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return err
	}
	if c.Directory == "" || c.WebPort == 0 || c.TCPPort == 0 || c.TCPPort == c.KadPort || !c.Bind.IsValid() || c.Bind.IsUnspecified() || c.Network == "" {
		return errors.New("use a named test network, explicit address, private directory and separate TCP and Kad port numbers")
	}
	if err := os.MkdirAll(c.Directory, 0700); err != nil {
		return err
	}
	path := filepath.Join(c.Directory, "node.pem")
	key, err := identity.LoadNodeKey(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err = identity.GenerateNodeKey()
		if err == nil {
			err = key.Save(path)
		}
	}
	if err != nil {
		return err
	}
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.Bind, c.TCPPort)))
	if err != nil {
		return err
	}
	defer pc.Close()
	config := node.Config{PolicyPath: filepath.Join(c.Directory, "policy.dat"), NetworkName: c.Network, Agent: "MyMule private review", Index: c.Index, Leaf: c.Leaf, PublishNames: c.PublishNames, PublishPath: filepath.Join(c.Directory, "publish.dat"), UploadSlots: 2, Warn: func(err error) { log.Print(err) }}
	if !c.Leaf && !c.Index {
		// A ROUTER keeps the records it holds over a restart (§10.3 Restart).
		config.IndexPath = filepath.Join(c.Directory, "store.dat")
	}
	if c.Index {
		config.IndexPath = filepath.Join(c.Directory, "index.dat")
		ep := netip.AddrPortFrom(c.Bind, c.TCPPort)
		if c.Bind.Is4() {
			config.Address4 = ep
		} else {
			config.Address6 = ep
		}
	}
	for _, raw := range c.Indexes {
		contacts, e := link.ParseNode(raw, true)
		if e != nil {
			return e
		}
		config.Indexes = append(config.Indexes, contacts...)
	}
	n, err := node.Start(pc, key, config)
	if err != nil {
		return err
	}
	defer func() {
		if err := n.Close(); err != nil {
			log.Print(err)
		}
	}()
	var roots [][32]byte
	for _, path := range c.Share {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || uint64(st.Size()) > c.MaxBytes {
			return errors.New("invalid share")
		}
		file, err := transfer.IndexFile(f, st.Size(), st.Name())
		if err != nil {
			return err
		}
		n.Share(file)
		root := file.Root()
		roots = append(roots, root)
		// §13.2: base32 tokens are written lower case, without padding.
		log.Printf("ed3k:file?b3=%s&sz=%d&ed2k=%x", strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(root[:])), file.Size(), file.ED2K())
	}
	bridge, err := review.New(n, review.Config{Directory: filepath.Join(c.Directory, "files"), Token: os.Getenv("ED3K_REVIEW_TOKEN"), MyMule: c.MyMule, APIKey: os.Getenv("MYMULE_API_KEY"), Named: true, MaxSize: c.MaxBytes})
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", c.WebPort))
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(ctx)
	// Advertise writes its publish state on the way out: wait for it, and
	// for Maintain, before the node closes.
	advertised := make(chan struct{})
	go func() {
		defer close(advertised)
		n.Advertise(ctx, roots, func(err error) { log.Print(err) })
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.Maintain(ctx, node.Discovery{Cache: filepath.Join(c.Directory, "contacts.json"), Sources: c.Sources, OnError: func(err error) { log.Print(err) }})
	}()
	defer func() { cancel(); <-done; <-advertised }()
	srv := http.Server{Handler: bridge, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
	log.Printf("Local review http://%s/  ed3k:node?id=%x&ep=%s", listener.Addr(), key.NodeID(), pc.LocalAddr())
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	err = srv.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}
