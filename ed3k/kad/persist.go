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
// spill marks, the quota holds, the publisher sites counted (§10.8 sites),
// the refused CLAIM zones (name.md §4.2) and the mail_epochs (mail.md §4),
// each a uvarint count and its entries;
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
	Stored time.Time
	Name   string
	// Data is the Signed of a signed kind, the sealed bytes of FRIEND and
	// MAIL, and for a source record a Store holding what came with it.
	Data      []byte
	Level     uint8
	Forwarded bool
	// First is CLAIM's first store, Seq MAIL's arrival number.
	First time.Time
	Seq   uint64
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

// savedSite is one site counted for an entry; with Refused, for a refused
// CLAIM zone remembered since At.
type savedSite struct {
	Target  ID
	Kind    wire.Kind
	Root    [32]byte
	Site    netip.Prefix
	Until   time.Time
	Refused bool
	At      time.Time
}

// savedBox is a MAIL target's mail_epoch, valid only while all Held records
// come back (mail.md §4).
type savedBox struct {
	Target ID
	Epoch  uint64
	Held   uint64
}
type savedIndex struct {
	Records []savedRecord
	Spill   []savedSpill
	Quota   []savedQuota
	Sites   []savedSite
	Boxes   []savedBox
}

var (
	indexMagic = []byte("ed3k kad store 3\n")
	// oldMagic starts every earlier format, all of development builds.
	oldMagic = []byte("ed3k kad store ")
)

// Bounds of one entry's encoding, for the file's size limit.
const (
	savedRecordSize = 16 + 10 + 32 + 17 + 3*10 + 10 + 2 + 2*255 + 2*3 + maxSignedSize + 256
	savedSiteSize   = 16 + 10 + 32 + 18 + 10 + 1 + 10
	savedBoxSize    = 16 + 8 + 10
	savedQuotaSize  = 16 + 10 + 32 + 18 + 32 + 10 + 17
	savedSpillSize  = 16 + 10 + 10
	savedFixedSize  = 1 << 20
)

// indexFileSize bounds the checkpoint of a store of capacity records, each
// with up to holdsPerRecord quota holds, sitesPerRecord sites, a spill mark,
// a mail_epoch, and http and links within the memory of its units.
func indexFileSize(capacity int) int64 {
	return savedFixedSize + int64(capacity)*(savedRecordSize+holdsPerRecord*savedQuotaSize+savedSpillSize+
		sitesPerRecord*savedSiteSize+savedBoxSize+recordMemory)
}

// SaveIndex writes the records held, their quota holds and spill marks. The
// store is held for reading only while the entries are listed; they are
// encoded after. The file's size limit is sized from the capacity.
func (n *Node) SaveIndex(file checkpoint.File, now time.Time) error {
	type row struct {
		target recordTarget
		r      storedRecord
	}
	s := &n.records
	s.mu.RLock()
	rows := make([]row, 0, s.count)
	for target, set := range s.sets {
		for _, r := range set {
			if now.Before(r.expires) {
				rows = append(rows, row{target, r})
			}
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
	for t, entries := range s.sites {
		for root, set := range entries {
			for site, until := range set {
				state.Sites = append(state.Sites, savedSite{Target: t.target, Kind: t.kind, Root: root, Site: site, Until: until})
			}
		}
	}
	for t, zones := range s.refused {
		for root, zone := range zones {
			for site, until := range zone.sites {
				state.Sites = append(state.Sites, savedSite{t.target, t.kind, root, site, until, true, zone.at})
			}
		}
	}
	for t, epoch := range s.boxes {
		state.Boxes = append(state.Boxes, savedBox{t.target, epoch, uint64(len(s.sets[t]))})
	}
	capacity := s.capacity
	s.mu.RUnlock()
	state.Records = make([]savedRecord, 0, len(rows))
	for _, row := range rows {
		r := row.r
		data, err := r.encode()
		if err != nil {
			return err
		}
		state.Records = append(state.Records, savedRecord{row.target.target, row.target.kind, r.pub, r.host.Addr(), r.expires, r.stored,
			r.name, data, r.level, r.forwarded, r.x().first, r.x().seq})
	}
	file.MaxSize = indexFileSize(capacity)
	if err := file.SaveBytes(state.encode()); err != nil {
		return fmt.Errorf("ed3k: held records not saved, a restart would lose them: %w", err)
	}
	return nil
}

// encode is the record's Data.
func (r storedRecord) encode() ([]byte, error) {
	switch {
	case r.x().sealed != nil:
		return r.x().sealed, nil
	case r.source != nil:
		return proto.Marshal(&wire.Store{Source: r.source, Http: r.x().http, Links: r.x().links, Proxy: r.signed})
	}
	return proto.Marshal(r.signed)
}

func (x savedIndex) encode() []byte {
	b := append([]byte(nil), indexMagic...)
	appendTime := func(b []byte, t time.Time) []byte {
		if t.IsZero() {
			return append(b, 0)
		}
		return binary.AppendUvarint(b, uint64(max(t.UnixNano(), 0)))
	}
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
		b = append(b, flag(r.Forwarded))
		b = appendBytes(b, []byte(r.Name))
		b = appendBytes(b, r.Data)
		b = appendTime(b, r.First)
		b = binary.AppendUvarint(b, r.Seq)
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
	b = binary.AppendUvarint(b, uint64(len(x.Sites)))
	for _, st := range x.Sites {
		b = append(b, st.Target[:]...)
		b = binary.AppendUvarint(b, uint64(st.Kind))
		b = append(b, st.Root[:]...)
		b = appendAddr(b, st.Site.Addr())
		b = append(b, byte(max(st.Site.Bits(), 0)))
		b = appendTime(b, st.Until)
		b = append(b, flag(st.Refused))
		b = appendTime(b, st.At)
	}
	b = binary.AppendUvarint(b, uint64(len(x.Boxes)))
	for _, box := range x.Boxes {
		b = append(b, box.Target[:]...)
		b = binary.BigEndian.AppendUint64(b, box.Epoch)
		b = binary.AppendUvarint(b, box.Held)
	}
	return b
}

func flag(set bool) byte {
	if set {
		return 1
	}
	return 0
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

func (r *indexReader) prefix() netip.Prefix {
	addr, bits := r.addr(), int(r.next(1)[0])
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	p := netip.PrefixFrom(addr, bits)
	if !p.IsValid() {
		r.fail()
	}
	return p
}

func decodeIndex(data []byte) (savedIndex, error) {
	var x savedIndex
	if !bytes.HasPrefix(data, indexMagic) {
		return x, checkpoint.ErrInvalid
	}
	r := &indexReader{b: data[len(indexMagic):]}
	x.Records = make([]savedRecord, r.count(16+1+32+1+1+1+2+1+1+1+1))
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
		rec.First, rec.Seq = r.time(), r.uvarint()
	}
	x.Spill = make([]savedSpill, r.count(16+1+1))
	for i := range x.Spill {
		x.Spill[i] = savedSpill{ID(r.next(16)), r.kind(), r.time()}
	}
	x.Quota = make([]savedQuota, r.count(16+1+32+1+1+32+1+1))
	for i := range x.Quota {
		q := &x.Quota[i]
		q.Target, q.Kind, q.Pub = ID(r.next(16)), r.kind(), [32]byte(r.next(32))
		q.Site = r.prefix()
		q.Root, q.Until, q.Host = [32]byte(r.next(32)), r.time(), r.addr()
	}
	x.Sites = make([]savedSite, r.count(16+1+32+1+1+1+1+1))
	for i := range x.Sites {
		st := &x.Sites[i]
		st.Target, st.Kind, st.Root, st.Site, st.Until = ID(r.next(16)), r.kind(), [32]byte(r.next(32)), r.prefix(), r.time()
		st.Refused, st.At = r.next(1)[0] != 0, r.time()
	}
	x.Boxes = make([]savedBox, r.count(16+8+1))
	for i := range x.Boxes {
		x.Boxes[i] = savedBox{ID(r.next(16)), binary.BigEndian.Uint64(r.next(8)), r.uvarint()}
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
	if !bytes.HasPrefix(data, indexMagic) && (bytes.HasPrefix(data, oldMagic) || bytes.HasPrefix(data, []byte("{"))) {
		// A format of earlier development builds, never released: its
		// records are dropped once, as on a first start.
		return nil
	}
	state, err := decodeIndex(data)
	if err != nil {
		return err
	}
	if len(state.Records) > limit || len(state.Spill) > limit || len(state.Quota) > holdsPerRecord*limit ||
		len(state.Sites) > sitesPerRecord*limit || len(state.Boxes) > limit {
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
		key, record, ok := n.decodeRecord(target, r, origin, now)
		if !ok {
			continue
		}
		record.stored = stored
		tmp.records.restore(target, key, record)
	}
	// The holds keep the ends they had, not one charged anew from now; a
	// hold whose record is gone lapses as it would have.
	t := &tmp.records
	t.pruneLedgers(now)
	for _, q := range state.Quota {
		if !now.Before(q.Until) || q.Until.After(now.Add(placedLifetime+time.Hour)) {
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
	for _, st := range state.Sites {
		target := recordTarget{st.Target, st.Kind}
		if !now.Before(st.Until) || st.Until.After(now.Add(placedLifetime+time.Hour)) || !sited(st.Kind) || !st.Site.IsValid() {
			continue
		}
		if st.Refused {
			t.restoreRefused(target, st)
			continue
		}
		t.countSite(target, st.Root, storedRecord{site: st.Site, expires: st.Until}, now)
	}
	for _, box := range state.Boxes {
		target := recordTarget{box.Target, wire.Kind_MAIL}
		// A record that did not come back moves the offsets: the epoch
		// restore chose stays then (mail.md §4).
		if held := len(t.sets[target]); held != 0 && uint64(held) == box.Held && box.Epoch != 0 {
			t.boxes[target] = box.Epoch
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
	n.records.expiry, n.records.held, n.records.units, n.records.crowds = t.expiry, t.held, t.units, t.crowds
	n.records.sites, n.records.refused, n.records.siteLapse, n.records.siteCount = t.sites, t.refused, t.siteLapse, t.siteCount
	n.records.boxes, n.records.arrivals = t.boxes, t.arrivals
	return nil
}

// decodeRecord checks a saved record as a Store's and returns it with its key.
func (n *Node) decodeRecord(target recordTarget, r savedRecord, g addressGroups, now time.Time) (recordKey, storedRecord, bool) {
	rule := ruleOf(target.kind)
	record := storedRecord{pub: r.Publisher, host: g.host, site: g.site, block: g.block, expires: r.Expires}
	key := recordKey{pub: r.Publisher}
	none := func() (recordKey, storedRecord, bool) { return recordKey{}, storedRecord{}, false }
	longest := rule.lifetime
	if signedKind(target.kind) || adKind(target.kind) || target.kind == wire.Kind_MAIL {
		longest += time.Hour // the clock tolerance of §10.7, mailEnd's rounding
	}
	if !n.stores(&wire.KadRequest{Kind: target.kind}) || rule.shape == 0 || r.Expires.After(now.Add(longest)) || len(r.Name) > 255 {
		return none()
	}
	open := func(signed *wire.Signed) *openedRecord {
		opened, err := openSigned(r.Publisher[:], target.kind, target.target, r.Level, signed, n.config.Named, now, true)
		if err != nil || !r.Expires.Equal(opened.until) || opened.verify() != nil {
			return nil
		}
		return opened
	}
	switch {
	case target.kind == wire.Kind_FRIEND || target.kind == wire.Kind_MAIL:
		if size := map[wire.Kind]int{wire.Kind_FRIEND: 384, wire.Kind_MAIL: 1024}[target.kind]; len(r.Data) != size {
			return none()
		}
		record.more = &extra{sealed: bytes.Clone(r.Data), seq: r.Seq}
	case rule.shape == shapePeer:
		held := new(wire.Store)
		if proto.Unmarshal(r.Data, held) != nil || !n.validSource(held.Source) {
			return none()
		}
		record.source, record.name = held.Source, r.Name
		key = recordKey{}
		copy(key.pub[:], held.Source.Id) // keyed by node ID, as putPeer
		if adKind(target.kind) {
			opened := open(held.Proxy)
			if opened == nil {
				return none()
			}
			record.signed = opened.signed
		}
		if len(held.Http)+len(held.Links) != 0 {
			record.more = &extra{http: held.Http, links: held.Links}
		}
	default:
		envelope := new(wire.Signed)
		if proto.Unmarshal(r.Data, envelope) != nil {
			return none()
		}
		opened := open(envelope)
		if opened == nil {
			return none()
		}
		key = opened.key
		record = newSigned(target.kind, r.Publisher, key.root, g, opened.signed, opened.record, opened.until, r.Level, r.Forwarded, now)
		if target.kind == wire.Kind_CLAIM && !r.First.IsZero() && r.First.Before(now) {
			record.more.first = r.First
		}
	}
	return key, record, true
}

// restoreRefused puts back one site of a refused CLAIM zone.
func (s *recordStore) restoreRefused(target recordTarget, st savedSite) {
	if s.roots[target][st.Root] != nil {
		return // held
	}
	zone := s.refused[target][st.Root]
	if zone == nil {
		if len(s.refused[target]) >= maxRefused || s.siteCount >= sitesPerRecord*s.capacity {
			return
		}
		zone = s.rememberRefused(target, st.Root, make(siteSet), st.At)
	}
	s.addSite(target, st.Root, zone.sites, st.Site, st.Until)
}

// restore puts back a record admitted before a restart (§10.3 Restart),
// bounded by capacity alone: the shares, the per-target limits and the keep
// places of §10.8 were met when it was stored, and judging them again in
// whatever order the checkpoint lists the records would drop some (internal
// review 5, item 3). A KEYWORD record gets its quota holds back, each lasting
// at least as long as the record.
func (s *recordStore) restore(target recordTarget, key recordKey, r storedRecord) bool {
	if s.count >= s.capacity || s.units+r.units(target.kind) > s.maxUnits() {
		return false
	}
	if _, held := s.sets[target][key]; held {
		return false
	}
	s.add(target, key, r)
	s.arrivals = max(s.arrivals, r.x().seq)
	if !placed(target.kind) {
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
