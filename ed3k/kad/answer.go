package kad

import (
	"bytes"
	"container/heap"
	"slices"
	"time"

	"mymule/ed3k/identity"
	wire "mymule/ed3k/proto"
)

// search answers a page of a target's records (§10.3 Paging). The store is
// held for reading only, so searches run side by side and a Store waits for
// at most those already running; each search does a bounded pass: names
// split and ranks computed when stored, only matches ranked, and only the
// offset+page+1 lowest kept (internal review 6, kad 1). Expired records are
// left out, not dropped: the sweep and the next Store drop them.
func (s *recordStore) search(target recordTarget, q *wire.Query, answer *wire.KadAnswer, now time.Time) {
	s.mu.RLock()
	rotate, moving := !now.Before(s.rotate), s.moving
	// Mail that ended goes before the pass: the offsets of what is left
	// change, and with them mail_epoch (mail.md §4).
	ended := target.kind == wire.Kind_MAIL && len(s.expiry) > 0 && !now.Before(s.expiry[0].at)
	s.mu.RUnlock()
	if rotate || ended {
		s.mu.Lock()
		if ended {
			s.expire(now)
		}
		s.rotateSecret(now)
		moving = s.moving
		s.mu.Unlock()
	}
	if moving {
		s.movePages()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	b := answerBuilder{answer: answer, keys: make(map[[32]byte]uint32)}
	switch {
	case target.kind == wire.Kind_MAIL:
		s.searchMail(target, int(q.Offset), answer, now)
	case sited(target.kind):
		s.searchEntries(target, int(q.Offset), &b, now)
	default:
		s.searchRecords(target, q, &b, now)
	}
}

// pick returns up to count records of a target from offset on in the paging
// order, and how many match in all.
func (s *recordStore) pick(target recordTarget, q *wire.Query, offset, count int, now time.Time) ([]storedRecord, int) {
	set := s.sets[target]
	slot := s.pageSlot(target)
	keep := offset + count
	top := make(pageHeap, 0, min(keep, len(set)))
	total := 0
	for key, record := range set {
		if !now.Before(record.expires) ||
			target.kind == wire.Kind_KEYWORD && (record.file == nil || !matchesRecord(q, record.file, record.words, record.ext, record.codec)) {
			continue
		}
		total++
		switch {
		case keep == 0:
		case len(top) < keep:
			heap.Push(&top, paged{record.pages[slot], key})
		case bytes.Compare(record.pages[slot][:], top[0].rank[:]) < 0:
			top[0] = paged{record.pages[slot], key}
			heap.Fix(&top, 0)
		}
	}
	slices.SortFunc(top, func(a, b paged) int { return bytes.Compare(a.rank[:], b.rank[:]) })
	if offset >= len(top) {
		return nil, total
	}
	records := make([]storedRecord, 0, len(top)-offset)
	for _, item := range top[offset:] {
		records = append(records, set[item.key])
	}
	return records, total
}

// searchRecords answers the kinds paged by rank. A SOURCE answer goes on
// with the target's anonymous sources, one sequence with the sources (§10.3
// Paging, hops.md §4.3).
func (s *recordStore) searchRecords(target recordTarget, q *wire.Query, b *answerBuilder, now time.Time) {
	limit := maxPaged
	if target.kind != wire.Kind_KEYWORD {
		limit = ruleOf(target.kind).max + ruleOf(wire.Kind_ANON).max
	}
	if int64(q.Offset) >= int64(limit) {
		return
	}
	offset, page := int(q.Offset), ruleOf(target.kind).page
	records, total := s.pick(target, q, offset, page, now)
	for _, r := range records {
		b.add(target.kind, r)
	}
	next := offset + len(records)
	if target.kind == wire.Kind_SOURCE {
		anon := recordTarget{target.target, wire.Kind_ANON}
		hidden, all := s.pick(anon, q, max(offset-total, 0), page-len(records), now)
		for _, r := range hidden {
			b.add(anon.kind, r)
		}
		next, total = next+len(hidden), total+all
	}
	b.answer.More = next < total && next < limit
}

// searchEntries answers MEMBER, ALIAS and CLAIM: one record per set, claim
// tuple or zone, those of most publisher sites first, ties by the node's
// page rank; of an entry's records the one of lowest rank, so no publisher
// chooses which is shown (file-set.md §6, alias.md §3, name.md §4.2).
func (s *recordStore) searchEntries(target recordTarget, offset int, b *answerBuilder, now time.Time) {
	type entry struct {
		root   [32]byte
		record storedRecord
		sites  int
		rank   [32]byte
	}
	var entries []entry
	for root, pubs := range s.roots[target] {
		e := entry{root: root}
		var best [32]byte
		for pub := range pubs {
			r := s.sets[target][recordKey{pub: pub, root: root}]
			if !now.Before(r.expires) {
				continue
			}
			named := root[:]
			if alias := r.x().alias; alias != nil {
				named = alias.Root
			}
			rank := identity.H("ed3k v1 page", s.secret[:], named, pub[:])
			if e.record.signed == nil || bytes.Compare(rank[:], best[:]) < 0 {
				e.record, best = r, rank
			}
		}
		if e.record.signed == nil {
			continue
		}
		e.sites = s.sites[target][root].count(now)
		if alias := e.record.x().alias; alias != nil {
			e.rank = identity.H("ed3k v1 page", s.secret[:], alias.Root, []byte{byte(alias.Rel)}, []byte(alias.Entry), []byte(alias.Password))
		} else {
			e.rank = identity.H("ed3k v1 page", s.secret[:], root[:])
		}
		entries = append(entries, e)
	}
	slices.SortFunc(entries, func(a, b entry) int {
		if a.sites != b.sites {
			return b.sites - a.sites
		}
		if c := bytes.Compare(a.rank[:], b.rank[:]); c != 0 {
			return c
		}
		return bytes.Compare(a.root[:], b.root[:])
	})
	if offset >= len(entries) {
		return
	}
	end := min(offset+ruleOf(target.kind).page, len(entries))
	for _, e := range entries[offset:end] {
		b.add(target.kind, e.record)
		b.answer.Sites = append(b.answer.Sites, uint32(e.sites))
	}
	b.answer.More = end < len(entries)
}

// searchMail answers a target's mail in arrival order (mail.md §4).
func (s *recordStore) searchMail(target recordTarget, offset int, answer *wire.KadAnswer, now time.Time) {
	answer.MailEpoch = s.boxes[target]
	var records []*extra
	for _, r := range s.sets[target] {
		if now.Before(r.expires) {
			records = append(records, r.more)
		}
	}
	if offset >= len(records) {
		return
	}
	slices.SortFunc(records, func(a, b *extra) int {
		if a.seq < b.seq {
			return -1
		}
		return 1
	})
	end := min(offset+ruleOf(target.kind).page, len(records))
	for _, r := range records[offset:end] {
		answer.Mail = append(answer.Mail, r.sealed)
	}
	answer.More = end < len(records)
}

// An answerBuilder puts records into the fields of their kind.
type answerBuilder struct {
	answer *wire.KadAnswer
	keys   map[[32]byte]uint32
}

// signed returns an answer's copy of a Signed, its key sent once.
func (b *answerBuilder) signed(r storedRecord) *wire.Signed {
	index, found := b.keys[r.pub]
	if !found {
		index = uint32(len(b.answer.Keys))
		b.keys[r.pub] = index
		b.answer.Keys = append(b.answer.Keys, bytes.Clone(r.pub[:]))
	}
	return &wire.Signed{Body: r.signed.Body, Sigs: r.signed.Sigs, Key: index}
}

func (b *answerBuilder) add(kind wire.Kind, r storedRecord) {
	a := b.answer
	switch kind {
	case wire.Kind_SOURCE, wire.Kind_LIVE, wire.Kind_SUB, wire.Kind_PROXY, wire.Kind_SVC:
		a.Sources = append(a.Sources, r.source)
	}
	switch kind {
	case wire.Kind_SOURCE:
		a.FileNames = append(a.FileNames, r.name)
		// In sources order, up to their own limits (§10.3; review K45).
		x := r.x()
		a.Http = append(a.Http, x.http[:min(len(x.http), maxAnswerLinks-len(a.Http))]...)
		a.Links = append(a.Links, x.links[:min(len(x.links), maxAnswerLinks-len(a.Links))]...)
	case wire.Kind_PROXY:
		a.Proxies = append(a.Proxies, b.signed(r))
	case wire.Kind_SVC:
		a.Services = append(a.Services, b.signed(r))
	case wire.Kind_FRIEND:
		a.Friends = append(a.Friends, r.x().sealed)
	case wire.Kind_ANON:
		if id, err := identity.NodeID(r.pub[:]); err == nil {
			a.Anon = append(a.Anon, id[:]...)
		}
	case wire.Kind_KEYWORD:
		a.Files = append(a.Files, b.signed(r))
	case wire.Kind_NOTE:
		a.Notes = append(a.Notes, b.signed(r))
	case wire.Kind_HEAD, wire.Kind_HIDDEN, wire.Kind_PART, wire.Kind_MEMBER:
		a.Sets = append(a.Sets, b.signed(r))
	case wire.Kind_GATE:
		a.Gate = b.signed(r)
	case wire.Kind_ALIAS:
		a.Aliases = append(a.Aliases, b.signed(r))
	case wire.Kind_NAME, wire.Kind_CLAIM:
		a.Names = append(a.Names, b.signed(r))
	}
}
