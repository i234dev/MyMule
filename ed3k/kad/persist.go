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
	for target := range s.sets {
		for _, r := range s.set(target, now) {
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

// LoadIndex runs before Listen. Rebuild through admission, preserving original
// expiry even when the remaining lifetime is less than a full refresh period.
// The checkpoint as a whole is authenticated; a single record that no longer
// passes admission (clock change, rotated keep rank, changed limits) is
// skipped rather than discarding everything else (review K15).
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
	if len(state.Records) > limit || len(state.Spill) > limit || len(state.Quota) > 2*limit {
		return checkpoint.ErrInvalid
	}
	cfg := n.config
	cfg.MaxRecords = capacity
	tmp := NewNode(cfg)
	tmp.records.secret, tmp.records.rotate = n.records.secret, n.records.rotate
	for _, r := range state.Records {
		if tmp.records.count >= capacity {
			break
		}
		if !r.Expires.After(now) || !r.Host.IsValid() {
			continue
		}
		target := recordTarget{r.Target, r.Kind}
		if r.Kind == wire.Kind_SOURCE {
			p := new(wire.Peer)
			if proto.Unmarshal(r.Data, p) != nil || !n.validSource(p) || r.Expires.After(now.Add(5*time.Hour)) || len(r.Name) > 255 {
				continue
			}
			if tmp.records.putSource(target, p, r.Name, r.Host, now) != wire.StoreResult_STORED {
				continue
			}
			key := recordKey{pub: r.Publisher}
			if saved, ok := tmp.records.sets[target][key]; ok {
				saved.expires = r.Expires
				tmp.records.sets[target][key] = saved
			}
		} else {
			envelope := new(wire.Signed)
			if proto.Unmarshal(r.Data, envelope) != nil {
				continue
			}
			body, clean, err := VerifyRecord(r.Publisher[:], r.Kind, r.Target, r.Level, envelope, now, true)
			if err != nil || !r.Expires.Equal(time.Unix(int64(body.Expires), 0)) {
				continue
			}
			tmp.records.putSigned(target, r.Publisher, r.Host, clean, body, r.Level, r.Forwarded, now)
		}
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
		} else if t.ledgerCount < 2*capacity {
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
	return nil
}
