package transfer

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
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
	// Throttle, when set, is called after each piece of file data received,
	// with its length: it waits for the caller's speed limit, and flow
	// control slows the sender. Set before use.
	Throttle func(n int)
	// Source supplies verified reservations for callback requests. Set before use.
	Source func() *wire.Peer
	// Redial, when set, lets a job's source come back by itself after the
	// recheck its uploader told (§12.5): it returns a new authenticated
	// session to the peer of old, whose connection has closed. Without it a
	// queued source ends with *Queued and the caller comes back.
	Redial func(ctx context.Context, old *protocol.Session) (*protocol.Session, error)
	// Moved, when set, returns the connection kept in place of old, which
	// lost to a duplicate (§4.6): a file stream on old is opened anew there
	// at once, keeping position or slot. It may return old itself when no
	// other is left; that one then stays.
	Moved func(ctx context.Context, old *protocol.Session) (*protocol.Session, error)
	// lost replaces Session.Superseded in tests.
	lost func(*protocol.Session) <-chan struct{}
	// waiting holds the live worker of each (uploader, file) of a job;
	// places the queue places held at uploaders, until they lapse there.
	waiting map[uploadID]*waiter
	places  map[uploadID]time.Time
	jobs    map[filehash.Digest][]*assembly
	// streams holds, per uploader, the turn of the worker whose file
	// stream is open to it; closed when that stream ends (§12.5).
	streams map[nodeID]chan struct{}
	mu      sync.Mutex
	records []penalty
	file    checkpoint.File
	named   bool
	tr      *transport.Transport
	// Penalty saves run outside mu, newest snapshot last.
	saveMu         sync.Mutex
	version, saved uint64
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

// Bounds of the §12.3 evidence. Skips (4 h, unproven or protocol faults)
// live in memory only and are never written; strikes and bans are kept
// across restarts. A full table evicts its oldest entry, never a new one.
const (
	maxSkips   = 4096
	maxStrikes = 32768
)

func (p penalty) skipOnly() bool { return p.Strike.IsZero() && p.BanUntil.IsZero() }

// end is when a record stops mattering (see prune).
func (p penalty) end() time.Time {
	end := p.SkipUntil
	for _, t := range []time.Time{p.Strike.Add(24 * time.Hour), p.BanUntil.Add(30 * 24 * time.Hour)} {
		if t.After(end) {
			end = t
		}
	}
	return end
}

// evictLocked drops the record of the given kind that ends first.
func (d *Downloader) evictLocked(skip bool) {
	victim := -1
	for i, p := range d.records {
		if p.skipOnly() == skip && (victim < 0 || p.end().Before(d.records[victim].end())) {
			victim = i
		}
	}
	if victim >= 0 {
		d.records = slices.Delete(d.records, victim, victim+1)
	}
}

// record notes a fault. A strike or ban is written to the policy file
// after d.mu is released (review X28): a slow fsync holds up no other
// download. Saves run one at a time, and a snapshot older than one already
// written is skipped.
func (d *Downloader) record(id uploadID, ip netip.Addr, provenBad bool, now time.Time) (penalty, error) {
	p, snapshot, version := d.recordLocked(id, ip, provenBad, now)
	if snapshot == nil {
		return p, nil
	}
	d.saveMu.Lock()
	defer d.saveMu.Unlock()
	if version <= d.saved {
		return p, nil
	}
	if err := d.file.Save(snapshot); err != nil {
		return p, err
	}
	d.saved = version
	return p, nil
}

// recordLocked returns the penalty and, when the file needs writing, a
// snapshot of the kept records with its version.
func (d *Downloader) recordLocked(id uploadID, ip netip.Addr, provenBad bool, now time.Time) (penalty, []penalty, uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.prune(now)
	skips := 0
	for i, old := range d.records {
		if !old.skipOnly() {
			continue
		}
		if !provenBad && old.Peer == id.peer && old.Root == id.root {
			d.records[i].SkipUntil = now.Add(4 * time.Hour)
			return d.records[i], nil, 0
		}
		skips++
	}
	p := penalty{Peer: id.peer, Root: id.root, SkipUntil: now.Add(4 * time.Hour)}
	if !provenBad {
		if skips >= maxSkips {
			d.evictLocked(true)
		}
		d.records = append(d.records, p)
		return p, nil, 0
	}
	p.Strike = now
	for _, old := range d.records {
		if old.Peer != id.peer || old.skipOnly() {
			continue
		}
		if now.Before(old.BanUntil) {
			return old, nil, 0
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
	if len(d.records)-skips >= maxStrikes {
		d.evictLocked(false)
	}
	d.records = append(d.records, p)
	if d.file.Path == "" {
		return p, nil, 0
	}
	d.version++
	return p, slices.DeleteFunc(slices.Clone(d.records), penalty.skipOnly), d.version
}

// skip stops using a peer as a source of a file for 4 h, without a strike
// (§12.3).
func (d *Downloader) skip(id uploadID) {
	if d != nil {
		_, _ = d.record(id, netip.Addr{}, false, time.Now())
	}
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

// WaitingAt is WaitingFor for one file.
func (d *Downloader) WaitingAt(user [16]byte, root filehash.Digest) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for id := range d.waiting {
		if id.root == root && identity.ED2KUserHash(id.peer) == user {
			return true
		}
	}
	now := time.Now()
	for id, until := range d.places {
		if id.root == root && now.Before(until) && identity.ED2KUserHash(id.peer) == user {
			return true
		}
	}
	return false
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
