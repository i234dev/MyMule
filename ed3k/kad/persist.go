package kad

import (
	"errors"
	"net/netip"
	"os"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/internal/checkpoint"
	wire "mymule/ed3k/proto"
)

// The checkpoint is signed by the local node. In particular SOURCE records
// carry no signature of their own and must never be imported from a peer.
type savedRecord struct {
	Target    ID
	Kind      wire.Kind
	Publisher [32]byte
	Host      netip.Addr
	Expires   time.Time
	Name      string
	Data      []byte
	Level     uint8
	Forwarded bool
}

type savedSpill struct {
	Target ID
	Kind   wire.Kind
	Until  time.Time
}
type savedQuota struct {
	Target ID
	Kind   wire.Kind
	Pub    [32]byte
	Site   netip.Prefix
	Root   [32]byte
	Until  time.Time
	Host   netip.Addr // address of the Store that charged it; zero in old files
}
type savedIndex struct {
	Records []savedRecord
	Spill   []savedSpill
	Quota   []savedQuota
}

func (n *Node) SaveIndex(file checkpoint.File, now time.Time) error {
	s := &n.records
	s.mu.Lock()
	rows := make([]savedRecord, 0, s.count)
	s.expire(now)
	for target, set := range s.sets {
		for _, r := range set {
			var msg proto.Message = r.signed
			if r.source != nil {
				msg = r.source
			}
			data, err := proto.Marshal(msg)
			if err != nil {
				s.mu.Unlock()
				return err
			}
			rows = append(rows, savedRecord{target.target, target.kind, r.pub, r.host.Addr(), r.expires, r.name, data, r.level, r.forwarded})
		}
	}
	state := savedIndex{Records: rows}
	for t, until := range s.spill {
		if now.Before(until) {
			state.Spill = append(state.Spill, savedSpill{t.target, t.kind, until})
		}
	}
	for t, ledger := range s.ledgers {
		for k, h := range ledger {
			if now.Before(h.until) {
				state.Quota = append(state.Quota, savedQuota{t.target, t.kind, k.pub, k.site, k.root, h.until, h.g.host.Addr()})
			}
		}
	}
	s.mu.Unlock()
	return file.Save(state)
}

// LoadIndex runs before Listen. It puts back the records held before the
// restart, each until its own end (§10.3 Restart), bounded only by the
// capacity: they were admitted when stored, so neither the store-wide
// shares nor the per-target limits are judged again (internal review 5,
// item 3). The checkpoint as a whole is authenticated; a single record that
// is no longer valid (clock change, malformed) is skipped rather than
// discarding everything else (review K15).
func (n *Node) LoadIndex(file checkpoint.File, now time.Time) error {
	var state savedIndex
	if err := file.Load(&state); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	capacity := n.records.capacity
	// The authenticated snapshot can predate a lower memory limit.
	// Keep the format bounds independent of the current admission limit.
	limit := max(capacity, maxStoreRecords)
	if len(state.Records) > limit || len(state.Spill) > limit || len(state.Quota) > holdsPerRecord*limit {
		return checkpoint.ErrInvalid
	}
	cfg := n.config
	cfg.MaxRecords = capacity
	tmp := NewNode(cfg)
	// A fresh store, not moving pages: every rank is taken under this secret.
	tmp.records.secret, tmp.records.rotate, tmp.records.gen = n.records.secret, n.records.rotate, n.records.gen
	for _, r := range state.Records {
		if tmp.records.count >= capacity {
			break
		}
		if !r.Expires.After(now) || !r.Host.IsValid() {
			continue
		}
		target := recordTarget{r.Target, r.Kind}
		origin := tmp.records.origin(r.Host)
		record := storedRecord{pub: r.Publisher, host: origin.host, site: origin.site, block: origin.block,
			expires: r.Expires, stored: now, level: r.Level, forwarded: r.Forwarded}
		if r.Kind == wire.Kind_SOURCE {
			p := new(wire.Peer)
			if proto.Unmarshal(r.Data, p) != nil || !n.validSource(p) || r.Expires.After(now.Add(5*time.Hour)) || len(r.Name) > 255 {
				continue
			}
			record.source, record.name, record.pub = p, r.Name, [32]byte{}
			copy(record.pub[:], p.Id) // keyed by node ID, as putSource
		} else {
			envelope := new(wire.Signed)
			if proto.Unmarshal(r.Data, envelope) != nil {
				continue
			}
			body, clean, err := VerifyRecord(r.Publisher[:], r.Kind, r.Target, r.Level, envelope, now, true)
			if err != nil || !r.Expires.Equal(time.Unix(int64(body.Expires), 0)) {
				continue
			}
			record.signed, record.file = clean, body.File
			if body.File != nil {
				record.root = [32]byte(body.File.Root)
			}
		}
		tmp.records.restore(target, recordKey{pub: record.pub, root: record.root}, record)
	}
	// The holds keep the ends they had, not one charged anew from now; a
	// hold whose record is gone lapses as it would have.
	t := &tmp.records
	t.pruneLedgers(now)
	for _, q := range state.Quota {
		if !now.Before(q.Until) || q.Until.After(now.Add(keywordLifetime+time.Hour)) {
			continue
		}
		target, k := recordTarget{q.Target, q.Kind}, quotaKey{q.Pub, q.Site, q.Root}
		if _, found := t.ledgers[target][k]; found {
			t.setUntil(target, k, later(q.Until, t.heldUntil(target, k, now)))
		} else if t.ledgerCount < holdsPerRecord*capacity {
			var g addressGroups
			if q.Host.IsValid() {
				g = t.origin(q.Host)
			}
			t.charge(target, k, q.Until, g)
		}
	}
	n.records.spill = make(map[recordTarget]time.Time)
	for _, x := range state.Spill {
		if len(n.records.spill) >= capacity {
			break
		}
		if now.Before(x.Until) {
			n.records.spill[recordTarget{x.Target, x.Kind}] = x.Until
		}
	}
	n.records.sets, n.records.count, n.records.usage, n.records.roots = t.sets, t.count, t.usage, t.roots
	n.records.ledgers, n.records.files, n.records.lapse, n.records.ledgerCount = t.ledgers, t.files, t.lapse, t.ledgerCount
	n.records.expiry = t.expiry
	return nil
}

// restore puts back a record admitted before a restart (§10.3 Restart),
// bounded by capacity alone: the shares, the per-target limits and the keep
// places of §10.8 were met when it was stored, and judging them again in
// whatever order the checkpoint lists the records would drop some (internal
// review 5, item 3). A KEYWORD record gets its quota holds back, each lasting
// at least as long as the record.
func (s *recordStore) restore(target recordTarget, key recordKey, r storedRecord) bool {
	if s.count >= s.capacity {
		return false
	}
	if _, held := s.sets[target][key]; held {
		return false
	}
	s.add(target, key, r)
	if target.kind != wire.Kind_KEYWORD {
		return true
	}
	for _, k := range []quotaKey{{pub: key.pub, root: key.root}, {site: r.site, root: key.root}} {
		if h, found := s.ledgers[target][k]; !found {
			s.charge(target, k, r.expires, r.groups())
		} else if r.expires.After(h.until) {
			s.setUntil(target, k, r.expires)
		}
	}
	return true
}
