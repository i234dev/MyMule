package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	"mymule/ed3k/protocol"
)

// SeedSource is supplied by the operator, never by a remote peer.
type SeedSource struct {
	URL string
	Key ed25519.PublicKey
}

type Discovery struct {
	Cache   string
	Seeds   []kad.Contact
	Sources []SeedSource
	OnError func(error)
	// Proxy follows the user's proxy settings for node list fetches;
	// nil means the environment's (HTTPS_PROXY, NO_PROXY).
	Proxy func(*http.Request) (*url.URL, error)
}

type snapshot struct {
	Network  [32]byte
	Saved    time.Time
	Contacts []kad.Contact
}

func (n *Node) readCache(path string) ([]kad.Contact, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var s snapshot
	if err = json.NewDecoder(io.LimitReader(f, 256<<10)).Decode(&s); err != nil {
		return nil, err
	}
	if s.Network != identity.H("ed3k v1 net", []byte(n.config.NetworkName)) || time.Since(s.Saved) > 30*24*time.Hour || s.Saved.After(time.Now()) || len(s.Contacts) > savedContacts {
		return nil, kad.ErrNodeFile
	}
	return s.Contacts, nil
}

func (n *Node) saveCache(path string) error {
	var families [2][]kad.Contact
	for i, v6 := range []bool{false, true} {
		peers := n.routing.Table(v6).Closest(n.id, 1280)
		rand.Shuffle(len(peers), func(i, j int) { peers[i], peers[j] = peers[j], peers[i] })
		families[i] = peers
	}
	contacts := pickSaved(families)
	if len(contacts) == 0 {
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".contacts-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(snapshot{identity.H("ed3k v1 net", []byte(n.config.NetworkName)), time.Now(), contacts})
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func dialSeed(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !endpoint.Allowed(netip.AddrPortFrom(ip, 443), false) {
			continue
		}
		conn, e := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if e == nil {
			return conn, nil
		}
		err = e
	}
	return nil, errors.Join(endpoint.ErrEndpoint, err)
}

const savedContacts = 200

// pickSaved takes up to 200 contacts in all, the families in turn
// (bootstrap.md §1; review K11: not 200 per family).
func pickSaved(families [2][]kad.Contact) []kad.Contact {
	var contacts []kad.Contact
	for i := 0; len(contacts) < savedContacts && i < max(len(families[0]), len(families[1])); i++ {
		for _, f := range families {
			if i < len(f) && len(contacts) < savedContacts {
				contacts = append(contacts, f[i])
			}
		}
	}
	return contacts
}

// defaultPort completes a proxy host as the transport dials it.
func defaultPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	port := map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}[u.Scheme]
	return net.JoinHostPort(u.Hostname(), port)
}

// checkTarget applies the target check of http-source.md §5 to a host the
// proxy resolves: an address literal must be global unicast and a localhost
// name is refused. Names are not resolved here, which would show the source
// host to the local resolver the user chose the proxy to avoid.
func checkTarget(host string) error {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !endpoint.Allowed(netip.AddrPortFrom(ip.Unmap(), 443), false) {
			return endpoint.ErrEndpoint
		}
		return nil
	}
	if host = strings.TrimSuffix(strings.ToLower(host), "."); host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return endpoint.ErrEndpoint
	}
	return nil
}

// fetchVia fetches one node list, through the user's proxy when one applies
// (review K11). Without a proxy every dialled address is checked; with one,
// the proxy is dialled as configured and the target host of the URL and of
// every redirect is checked as far as possible without resolving it.
func (n *Node) fetchVia(ctx context.Context, s SeedSource, proxy func(*http.Request) (*url.URL, error)) ([]kad.Contact, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", s.URL, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Hostname() == "" || len(s.Key) != 32 {
		return nil, kad.ErrNodeFile
	}
	if proxy == nil {
		proxy = http.ProxyFromEnvironment
	}
	var mu sync.Mutex
	proxies := make(map[string]bool)
	proxied := func(r *http.Request) (*url.URL, error) {
		u, err := proxy(r)
		if u != nil && err == nil {
			if err = checkTarget(r.URL.Hostname()); err != nil {
				return nil, err
			}
			mu.Lock()
			proxies[defaultPort(u)] = true
			mu.Unlock()
		}
		return u, err
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		viaProxy := proxies[addr]
		mu.Unlock()
		if viaProxy {
			return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, network, addr)
		}
		return dialSeed(ctx, network, addr)
	}
	tr := &http.Transport{Proxy: proxied, DialContext: dial, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 32768}
	client := http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || r.URL.Scheme != "https" || r.URL.User != nil {
			return kad.ErrNodeFile
		}
		r.Header.Del("Referer")
		return nil
	}}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, kad.ErrNodeFile
	}
	return kad.ReadNodeFile(res.Body, s.Key, n.config.NetworkName, time.Now(), 30*24*time.Hour)
}

// Maintain runs until cancellation. Cache entries are only dial candidates.
// Call once, in a dedicated goroutine, after Start.
func (n *Node) Maintain(ctx context.Context, d Discovery) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(n.ctx, cancel)
	defer stop()
	warn := func(err error) {
		if err != nil && ctx.Err() == nil && d.OnError != nil {
			d.OnError(err)
		}
	}
	cached := []kad.Contact(nil)
	if d.Cache != "" {
		var err error
		cached, err = n.readCache(d.Cache)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			warn(err)
		}
		defer func() {
			if err := n.saveCache(d.Cache); err != nil && d.OnError != nil {
				d.OnError(err)
			}
		}()
	}
	var nextSave, nextIndex time.Time
	var saveFailure string
	join := joinState{delay: 5 * time.Minute}
	retry := make(map[kad.Contact]time.Time)
	var probes [2]probeSchedule
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		now := time.Now()
		if (n.config.Index || n.router()) && !now.Before(nextIndex) {
			// A ROUTER keeps its records over a restart too (§10.3
			// Restart, review router 6); Close saves them once more.
			// A failing save is reported once when it starts failing or
			// fails otherwise, not at every interval (internal review 6,
			// kad 2).
			if err := n.saveIndex(); err == nil {
				saveFailure = ""
			} else if err.Error() != saveFailure {
				saveFailure = err.Error()
				warn(err)
			}
			nextIndex = now.Add(storeSaveInterval(n.config.Index))
		}
		n.watchNetwork(&n.netWatch, now)
		count := 0
		for i, v6 := range []bool{false, true} {
			n.probe(ctx, v6, &probes[i])
			count += len(n.routing.Table(v6).Closest(n.id, 10))
			n.routing.Maintain(ctx, v6, func(ctx context.Context, c kad.Contact) (*protocol.Session, func(), error) {
				s, err := n.Connect(ctx, c)
				return s, nil, err
			})
		}
		// Initial ReachTests before relays (§9.3 step 1).
		n.maintainRelaysFor(ctx, retry, [2]bool{probes[0].tried, probes[1].tried})
		if count == 0 && !now.Before(join.next) {
			n.firstContact(ctx, d, &join, cached, warn)
		} else if count > 0 {
			join.next = now.Add(5 * time.Minute)
			if count >= 10 {
				join.delay = 5 * time.Minute
			}
			if d.Cache != "" && !now.Before(nextSave) {
				warn(n.saveCache(d.Cache))
				nextSave = now.Add(15 * time.Minute)
			}
		}
		for waiting := true; waiting; {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				waiting = false
			case <-n.relayWake:
				// A reservation ended: replace it at once (§9.4), not at
				// the next tick (review N24).
				n.maintainRelaysFor(ctx, retry, [2]bool{probes[0].tried, probes[1].tried})
			}
		}
	}
}

// storeSaveInterval is how often Maintain writes the held records: every
// minute at an index node, every 10 min at a ROUTER, whose store is the
// larger share of the network's and whose records a few minutes' loss on a
// crash costs only redundancy (K = 10 nodes hold each).
func storeSaveInterval(index bool) time.Duration {
	if index {
		return time.Minute
	}
	return 10 * time.Minute
}
