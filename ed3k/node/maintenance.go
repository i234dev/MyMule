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
	"os"
	"path/filepath"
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
	if s.Network != identity.H("ed3k v1 net", []byte(n.config.NetworkName)) || time.Since(s.Saved) > 30*24*time.Hour || s.Saved.After(time.Now()) || len(s.Contacts) > 400 {
		return nil, kad.ErrNodeFile
	}
	return s.Contacts, nil
}

func (n *Node) saveCache(path string) error {
	var contacts []kad.Contact
	for _, v6 := range []bool{false, true} {
		peers := n.routing.Table(v6).Closest(n.id, 1280)
		rand.Shuffle(len(peers), func(i, j int) { peers[i], peers[j] = peers[j], peers[i] })
		contacts = append(contacts, peers[:min(200, len(peers))]...)
	}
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

func (n *Node) fetch(ctx context.Context, s SeedSource) ([]kad.Contact, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", s.URL, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Hostname() == "" || len(s.Key) != 32 {
		return nil, kad.ErrNodeFile
	}
	tr := &http.Transport{DialContext: dialSeed, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 32768}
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
	var nextFetch, nextJoin, nextSave, nextIndex time.Time
	var fetched [][]kad.Contact
	delay := 5 * time.Minute
	retry := make(map[kad.Contact]time.Time)
	var probes [2]probeSchedule
	var watch netWatch
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		now := time.Now()
		if n.config.Index && !now.Before(nextIndex) {
			warn(n.saveIndex())
			nextIndex = now.Add(time.Minute)
		}
		n.watchNetwork(&watch, 15*time.Second, now)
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
		if count == 0 && !now.Before(nextJoin) {
			lists := append([][]kad.Contact{cached, d.Seeds}, fetched...)
			_, err := n.Bootstrap(ctx, lists...)
			if err != nil && len(d.Sources) > 0 && !now.Before(nextFetch) {
				nextFetch = now.Add(6 * time.Hour)
				var fresh [][]kad.Contact
				for _, i := range rand.Perm(len(d.Sources)) {
					contacts, e := n.fetch(ctx, d.Sources[i])
					warn(e)
					if len(contacts) > 0 {
						fresh = append(fresh, contacts)
					}
					if len(fresh) == 2 || ctx.Err() != nil {
						break
					}
				}
				if len(fresh) > 0 {
					fetched = fresh
					_, err = n.Bootstrap(ctx, fresh...)
				}
			}
			warn(err)
			nextJoin = time.Now().Add(delay)
			delay = min(6*time.Hour, max(15*time.Minute, delay*2))
		} else if count > 0 {
			nextJoin = now.Add(5 * time.Minute)
			if count >= 10 {
				delay = 5 * time.Minute
			}
			if d.Cache != "" && !now.Before(nextSave) {
				warn(n.saveCache(d.Cache))
				nextSave = now.Add(15 * time.Minute)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
