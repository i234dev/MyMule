package kad

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/internal/checkpoint"
	wire "mymule/ed3k/proto"
)

// The checkpoint is signed by the local node. In particular SOURCE records
// carry no signature of their own and must never be imported from a peer.
//
// It is a compact binary encoding (internal review 6, kad 2): a router at
// its full capacity and an index node at 524,288 records must stay saveable,
// which signed JSON with IDs as number arrays (some 1,240 B per keyword
// record) was not under 48 MiB. Layout, after the magic: the records, the
// spill marks and the quota holds, each a uvarint count and its entries;
// integers are uvarints, times Unix nanoseconds, byte strings a uvarint
// length and the bytes, addresses one length byte (0, 4 or 16) and the
// bytes, prefixes an address and one byte of bits.
type savedRecord struct {
	Target    ID
	Kind      wire.Kind
	Publisher [32]byte
	Host      netip.Addr
	Expires   time.Time
	// Stored is when the record was stored: rule 2 of §10.8 drops the one
	// stored longest ago, so the order outlives a restart.
	Stored    time.Time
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
	Host   netip.Addr // address of the Store that charged it
}
type savedIndex struct {
	Records []savedRecord
	Spill   []savedSpill
	Quota   []savedQuota
}

var indexMagic = []byte("ed3k kad store 2\n")

// Bounds of one entry's encoding, for the file's size limit.
const (
	savedRecordSize = 16 + 10 + 32 + 17 + 2*10 + 2 + 255 + 2*3 + maxSignedSize + 64
	savedQuotaSize  = 16 + 10 + 32 + 18 + 32 + 10 + 17
	savedSpillSize  = 16 + 10 + 10
	savedFixedSize  = 1 << 20
)

// indexFileSize bounds the checkpoint of a store of capacity records, each
// with up to holdsPerRecord quota holds and a spill mark.
func indexFileSize(capacity int) int64 {
	return savedFixedSize + int64(capacity)*(savedRecordSize+holdsPerRecord*savedQuotaSize+savedSpillSize)
}

// SaveIndex writes the records held, their quota holds and spill marks. The
// store is held for reading only while the entries are listed; they are
// encoded after. The file's size limit is sized from the capacity.
func (n *Node) SaveIndex(file checkpoint.File, now time.Time) error {
	type row struct {
		target    recordTarget
		pub       [32]byte
		host      netip.Addr
		expires   time.Time
		stored    time.Time
		name      string
		msg       proto.Message
		level     uint8
		forwarded bool
	}
	s := &n.records
	s.mu.RLock()
	rows := make([]row, 0, s.count)
	for target, set := range s.sets {
		for _, r := range set {
			if !now.Before(r.expires) {
				continue
			}
			var msg proto.Message = r.signed
			if r.source != nil {
				msg = r.source
			}
			rows = append(rows, row{target, r.pub, r.host.Addr(), r.expires, r.stored, r.name, msg, r.level, r.forwarded})
		}
	}
	var state savedIndex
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
	capacity := s.capacity
	s.mu.RUnlock()
	state.Records = make([]savedRecord, 0, len(rows))
	for _, r := range rows {
		data, err := proto.Marshal(r.msg)
		if err != nil {
			return err
		}
		state.Records = append(state.Records, savedRecord{r.target.target, r.target.kind, r.pub, r.host, r.expires, r.stored, r.name, data, r.level, r.forwarded})
	}
	file.MaxSize = indexFileSize(capacity)
	if err := file.SaveBytes(state.encode()); err != nil {
		return fmt.Errorf("ed3k: held records not saved, a restart would lose them: %w", err)
	}
	return nil
}

func (x savedIndex) encode() []byte {
	b := append([]byte(nil), indexMagic...)
	appendTime := func(b []byte, t time.Time) []byte { return binary.AppendUvarint(b, uint64(max(t.UnixNano(), 0))) }
	appendBytes := func(b, v []byte) []byte { return append(binary.AppendUvarint(b, uint64(len(v))), v...) }
	appendAddr := func(b []byte, a netip.Addr) []byte {
		if !a.IsValid() {
			return append(b, 0)
		}
		return append(append(b, byte(a.BitLen()/8)), a.AsSlice()...)
	}
	b = binary.AppendUvarint(b, uint64(len(x.Records)))
	for _, r := range x.Records {
		b = append(b, r.Target[:]...)
		b = binary.AppendUvarint(b, uint64(r.Kind))
		b = append(b, r.Publisher[:]...)
		b = appendAddr(b, r.Host)
		b = appendTime(b, r.Expires)
		b = appendTime(b, r.Stored)
		b = append(b, r.Level)
		forwarded := byte(0)
		if r.Forwarded {
			forwarded = 1
		}
		b = append(b, forwarded)
		b = appendBytes(b, []byte(r.Name))
		b = appendBytes(b, r.Data)
	}
	b = binary.AppendUvarint(b, uint64(len(x.Spill)))
	for _, sp := range x.Spill {
		b = append(b, sp.Target[:]...)
		b = binary.AppendUvarint(b, uint64(sp.Kind))
		b = appendTime(b, sp.Until)
	}
	b = binary.AppendUvarint(b, uint64(len(x.Quota)))
	for _, q := range x.Quota {
		b = append(b, q.Target[:]...)
		b = binary.AppendUvarint(b, uint64(q.Kind))
		b = append(b, q.Pub[:]...)
		b = appendAddr(b, q.Site.Addr())
		b = append(b, byte(max(q.Site.Bits(), 0)))
		b = append(b, q.Root[:]...)
		b = appendTime(b, q.Until)
		b = appendAddr(b, q.Host)
	}
	return b
}

// indexReader decodes the checkpoint; the first error sticks.
type indexReader struct {
	b   []byte
	err error
}

func (r *indexReader) fail() { r.err, r.b = checkpoint.ErrInvalid, nil }

func (r *indexReader) next(n int) []byte {
	if r.err != nil || n < 0 || len(r.b) < n {
		r.fail()
		return make([]byte, max(n, 0))
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *indexReader) uvarint() uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.fail()
		return 0
	}
	r.b = r.b[n:]
	return v
}

// count reads an entry count, each entry at least least bytes long.
func (r *indexReader) count(least int) int {
	v := r.uvarint()
	if v > uint64(len(r.b)/least) {
		r.fail()
		return 0
	}
	return int(v)
}

func (r *indexReader) kind() wire.Kind {
	v := r.uvarint()
	if v > math.MaxInt32 {
		r.fail()
	}
	return wire.Kind(int32(v))
}

func (r *indexReader) time() time.Time {
	v := r.uvarint()
	if v > math.MaxInt64 {
		r.fail()
	}
	return time.Unix(0, int64(v))
}

func (r *indexReader) bytes() []byte {
	n := r.uvarint()
	if n > uint64(len(r.b)) {
		r.fail()
		return nil
	}
	return r.next(int(n))
}

func (r *indexReader) addr() netip.Addr {
	switch n := r.next(1)[0]; n {
	case 0:
		return netip.Addr{}
	case 4, 16:
		a, _ := netip.AddrFromSlice(r.next(int(n)))
		return a
	}
	r.fail()
	return netip.Addr{}
}

func decodeIndex(data []byte) (savedIndex, error) {
	var x savedIndex
	if !bytes.HasPrefix(data, indexMagic) {
		return x, checkpoint.ErrInvalid
	}
	r := &indexReader{b: data[len(indexMagic):]}
	x.Records = make([]savedRecord, r.count(16+1+32+1+1+1+2+1+1))
	for i := range x.Records {
		rec := &x.Records[i]
		rec.Target = ID(r.next(16))
		rec.Kind = r.kind()
		rec.Publisher = [32]byte(r.next(32))
		rec.Host = r.addr()
		rec.Expires, rec.Stored = r.time(), r.time()
		flags := r.next(2)
		rec.Level, rec.Forwarded = flags[0], flags[1] != 0
		rec.Name = string(r.bytes())
		rec.Data = r.bytes() // into data, alive while decoded
	}
	x.Spill = make([]savedSpill, r.count(16+1+1))
	for i := range x.Spill {
		x.Spill[i] = savedSpill{ID(r.next(16)), r.kind(), r.time()}
	}
	x.Quota = make([]savedQuota, r.count(16+1+32+1+1+32+1+1))
	for i := range x.Quota {
		q := &x.Quota[i]
		q.Target, q.Kind, q.Pub = ID(r.next(16)), r.kind(), [32]byte(r.next(32))
		if site, bits := r.addr(), int(r.next(1)[0]); site.IsValid() {
			if q.Site = netip.PrefixFrom(site, bits); !q.Site.IsValid() {
				r.fail()
			}
		}
		q.Root, q.Until, q.Host = [32]byte(r.next(32)), r.time(), r.addr()
	}
	if r.err != nil || len(r.b) != 0 {
		return savedIndex{}, checkpoint.ErrInvalid
	}
	return x, nil
}

// LoadIndex runs before Listen. It puts back the records held before the
// restart, each until its own end (§10.3 Restart), bounded only by the
// capacity: they were admitted when stored, so neither the store-wide
// shares nor the per-target limits are judged again (internal review 5,
// item 3). The checkpoint as a whole is authenticated; a single record that
// is no longer valid (clock change, malformed) is skipped rather than
// discarding everything else (review K15).
func (n *Node) LoadIndex(file checkpoint.File, now time.Time) error {
	capacity := n.records.capacity
	// The authenticated snapshot can predate a lower memory limit.
	// Keep the format bounds independent of the current admission limit.
	limit := max(capacity, maxStoreRecords)
	file.MaxSize = indexFileSize(limit)
	data, err := file.LoadBytes()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if bytes.HasPrefix(data, []byte("{")) {
		// The JSON format of earlier development builds, never released:
		// its records are dropped once, as on a first start.
		return nil
	}
	state, err := decodeIndex(data)
	if err != nil {
		return err
	}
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
		// The time it was stored keeps the order of rule 2 (§10.8); never
		// one ahead of now.
		stored := r.Stored
		if stored.IsZero() || stored.After(now) {
			stored = now
		}
		record := storedRecord{pub: r.Publisher, host: origin.host, site: origin.site, block: origin.block,
			expires: r.Expires, stored: stored, level: r.Level, forwarded: r.Forwarded}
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
