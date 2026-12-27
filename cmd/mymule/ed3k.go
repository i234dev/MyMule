package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"time"

	"mymule/internal/config"
	"mymule/internal/download"
	"mymule/internal/ed2k"
	"mymule/internal/ed3knet"
	"mymule/internal/ipfilter"
	"mymule/internal/peer"
	"mymule/internal/share"
	"mymule/internal/upload"
)

// ed3k in the daemon: the node, wired to the download manager and the shared
// library.

// ed3kKeyFile is the node's identity, in the data folder.
const ed3kKeyFile = "ed3k.key"

// userHash returns our eD2K user hash. With ed3k on, a new installation gets
// one derived from its node ID, which tells other clients that it speaks ed3k
// too (ed3k §14.2). An existing hash is kept, as others know our credits by
// it, unless ed3k_user_hash asks for the change.
func userHash() (ed2k.Hash, error) {
	if !settings.ED3K {
		return config.UserHash(nil)
	}
	derived := func() (h ed2k.Hash, err error) {
		path, err := config.Path(ed3kKeyFile)
		if err != nil {
			return h, err
		}
		key, err := ed3knet.LoadKey(path)
		if err != nil {
			return h, fmt.Errorf("ed3k key: %w", err)
		}
		return ed3knet.UserHash(key), nil
	}
	orRandom := derived
	if _, err := derived(); err != nil {
		logf("%v: MyMule goes on without ed3k", err)
		orRandom = nil // eD2K and Kad must work whatever happens to ed3k
	}
	have, err := config.UserHash(orRandom)
	if err != nil || orRandom == nil {
		return have, err
	}
	// A derived hash of another key (the key file was lost) would send
	// everybody to a node that does not exist.
	if !settings.ED3KUserHash && !ed3knet.IsDerived(have) {
		return have, nil
	}
	want, err := derived()
	if err != nil || want == have {
		return have, nil
	}
	if err := config.ReplaceUserHash(want); err != nil {
		return have, err
	}
	logf("eD2K user hash changed to the one of our ed3k node; the old one is in userhash.old")
	return want, nil
}

// setupED3K opens the ed3k port and creates the node, adding its hooks to dc;
// *m is the manager once it exists. When ed3k cannot run, it returns nil and
// says why in dc.ED3KProblem: everything else goes on without it.
func setupED3K(dc *download.Config, m **download.Manager, lib *share.Library, up *upload.Manager, port uint16, kad bool, nick string) *ed3knet.Engine {
	fail := func(format string, args ...any) *ed3knet.Engine {
		dc.ED3KProblem = fmt.Sprintf(format, args...)
		logf("ed3k disabled: %s", dc.ED3KProblem)
		return nil
	}
	if kad && port == settings.KadPort {
		return fail("port and kad_port are both %d; ed3k needs the UDP port with the number of port: choose another kad_port", port)
	}
	dir, err := config.Dir()
	if err != nil {
		return fail("%v", err)
	}
	key, err := ed3knet.LoadKey(filepath.Join(dir, ed3kKeyFile))
	if err != nil {
		return fail("its key: %v", err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)}) // IPv4 and IPv6
	if err != nil {
		if conn, err = net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)}); err != nil {
			return fail("cannot use UDP port %d: %v", port, err)
		}
	}
	cfg := ed3knet.Config{
		Dir: filepath.Join(dir, "ed3k"), Key: key, Conn: ipfilter.PacketConn(conn, dc.IPFilter),
		Nick: nick, Agent: "MyMule " + version, Library: lib,
		Downloads: func() ed3knet.Downloads {
			if *m == nil {
				return nil
			}
			return *m
		},
		DownloadThrottle: func(n int) { (*m).ThrottleDownload(n) },
		UploadSlots:      max(settings.UploadSlots/2, 1),
		FirstContacts:    true, FetchNodes: settings.ED3KFetchNodes,
		Log: logf, Debug: dc.Debug,
	}
	if up != nil {
		cfg.UploadThrottle = up.Throttle
	}
	e, err := ed3knet.New(cfg)
	if err != nil {
		conn.Close()
		return fail("%v", err)
	}
	dc.ED3KSearch, dc.ED3KStatus, dc.ED3KAddNode = e.Search, e.Status, e.AddNode
	hint := func(ip net.IP, port uint16, user ed2k.Hash) {
		if a, ok := netip.AddrFromSlice(ip); ok {
			e.Hint(a, port, user)
		}
	}
	dc.OnPeerSource = hint
	hello := dc.OnPeerHello
	dc.OnPeerHello = func(ip net.IP, h peer.Hello) {
		if hello != nil {
			hello(ip, h)
		}
		hint(ip, h.Port, h.UserHash)
	}
	logf("ed3k: UDP port %d, node %s", port, e.Status().ID)
	return e
}

// watchED3KPort tells the node once its port is open on the router, so that it
// checks again whether others reach it.
func (e *engine) watchED3KPort(ctx context.Context) {
	if e.portmap == nil {
		return
	}
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if e.portmap.State().Method != "" {
				e.ed3k.PortMapped()
				return
			}
		}
	}
}
