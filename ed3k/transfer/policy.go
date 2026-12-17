package transfer

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/identity"
	"mymule/ed3k/internal/checkpoint"
	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

type nodeID = [identity.NodeIDSize]byte
type penalty struct {
	Peer      nodeID
	Root      filehash.Digest
	SkipUntil time.Time
	Strike    time.Time
	BanUntil  time.Time
	Host      netip.Prefix
	HostUntil time.Time
}

// Downloader keeps local §12.3 evidence. Transport enforcement happens outside
// the lock and only after the BadBlock write has been attempted.
type Downloader struct {
	// Source supplies verified reservations for callback requests. Set before use.
	Source func() *wire.Peer
	// Redial, when set, lets a job's source come back by itself after the
	// recheck its uploader told (§12.5): it returns a new authenticated
	// session to the peer of old, whose connection has closed. Without it a
	// queued source ends with *Queued and the caller comes back.
	Redial func(ctx context.Context, old *protocol.Session) (*protocol.Session, error)
	// waiting holds the live worker of each (uploader, file) of a job;
	// places the queue places held at uploaders, until they lapse there.
	waiting map[uploadID]*waiter
	places  map[uploadID]time.Time
	jobs    map[filehash.Digest]int
	mu      sync.Mutex
	records []penalty
	file    checkpoint.File
	named   bool
	tr      *transport.Transport
}

func NewDownloader(f checkpoint.File, named bool) (*Downloader, error) {
	d := &Downloader{file: f, named: named}
	if f.Path != "" {
		if err := f.Load(&d.records); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	d.prune(time.Now())
	return d, nil
}

func (d *Downloader) Bind(tr *transport.Transport) {
	d.tr = tr
	for _, p := range d.records {
		if !p.BanUntil.IsZero() {
			tr.Deny(p.Peer, p.BanUntil, p.Host, p.HostUntil)
		}
	}
}

func (d *Downloader) prune(now time.Time) {
	out := d.records[:0]
	for _, p := range d.records {
		if now.Before(p.SkipUntil) || now.Before(p.Strike.Add(24*time.Hour)) || now.Before(p.BanUntil.Add(30*24*time.Hour)) {
			out = append(out, p)
		}
	}
	d.records = out
}

func (d *Downloader) allowed(id uploadID, now time.Time) bool {
	if d == nil {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range d.records {
		if p.Peer == id.peer && (now.Before(p.BanUntil) || p.Root == id.root && now.Before(p.SkipUntil)) {
			return false
		}
	}
	return true
}

func (d *Downloader) record(id uploadID, ip netip.Addr, provenBad bool, now time.Time) (penalty, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.prune(now)
	if len(d.records) >= 32768 {
		return penalty{}, errors.New("ed3k: transfer evidence limit reached")
	}
	p := penalty{Peer: id.peer, Root: id.root, SkipUntil: now.Add(4 * time.Hour)}
	if provenBad {
		p.Strike = now
		for _, old := range d.records {
			if old.Peer != id.peer {
				continue
			}
			if now.Before(old.BanUntil) {
				return old, nil
			}
			if now.Before(old.BanUntil.Add(30 * 24 * time.Hour)) {
				p.BanUntil = now.Add(30 * 24 * time.Hour)
				break
			}
			if now.Before(old.Strike.Add(24 * time.Hour)) {
				p.BanUntil = now.Add(24 * time.Hour)
			}
		}
		if !p.BanUntil.IsZero() && ip.IsValid() && !(d.named && endpoint.Private(ip)) {
			p.Host, _ = addressGroups(ip)
			p.HostUntil = now.Add(time.Hour)
		}
	}
	d.records = append(d.records, p)
	if d.file.Path != "" {
		return p, d.file.Save(d.records)
	}
	return p, nil
}

func (d *Downloader) fault(s *protocol.Session, root filehash.Digest, provenBad bool) error {
	if d == nil {
		return nil
	}
	remote, _ := endpoint.UDP(s.RemoteAddr())
	p, err := d.record(uploadID{s.PeerNodeID(), root}, remote.Addr(), provenBad, time.Now())
	if !p.BanUntil.IsZero() && d.tr != nil {
		d.tr.Deny(p.Peer, p.BanUntil, p.Host, p.HostUntil)
	}
	return err
}

// WaitingFor reports a queue place or slot held at an uploader, connected or
// not, for a derived user hash (§14.4). This never starts a dial, changes the
// eD2K identity or authenticates a peer.
func (d *Downloader) WaitingFor(user [16]byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for id := range d.waiting {
		if identity.ED2KUserHash(id.peer) == user {
			return true
		}
	}
	now := time.Now()
	for id, until := range d.places {
		if now.Before(until) && identity.ED2KUserHash(id.peer) == user {
			return true
		}
	}
	return false
}
