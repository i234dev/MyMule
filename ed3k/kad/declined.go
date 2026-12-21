package kad

import (
	"slices"

	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// declinedKind reports a record kind of version 1 that belongs to an
// optional extension this build does not implement: every kind of the
// §10.3 enum but SOURCE, KEYWORD and NOTE.
//
// A ROUTER must not answer a version-1 kind as not responsible (§10.3
// "Every ROUTER stores every record kind of version 1"); the spec author
// allowed leaving the extensions out of this first version (review 4). The
// least harmful answer that keeps the wire rules is a whole-kind decline
// (§10.3 Declining): responsibility, contacts, load and spill stay as
// without it, so lookups judge this node as usual and walk on; every
// record of a Store is answered DECLINED before its checks (§10.3 order of
// checks, step 4), which tells the publisher nothing about the target or
// other nodes and sends it to further nodes (§10.4 Declined stores); a
// search is answered responsible with no records and more = false, as a
// node that leaves all held records out of its answers (§10.3 Declining),
// so a searcher merges the other closest-set members' answers. The spec
// allows a whole-kind decline only by operator configuration, never as
// shipped: an open question for the spec author.
func declinedKind(kind wire.Kind) bool {
	return kind > wire.Kind_NOTE && kind <= wire.Kind_SVC
}

// declineStore answers a Store of a declined kind per record, in field
// order (§10.3): DECLINED for a record of kind, REJECTED for one of another
// kind ("not of kind"), every record after the 256th REJECTED; a Store with
// no record of kind is Error{MALFORMED} (§10.3 order of checks, step 3).
// http, links, file_names, proxy and service belong to the source record and
// get no entry.
func declineStore(kind wire.Kind, s *wire.Store) ([]wire.StoreResult, error) {
	fields := []struct {
		count int
		kinds []wire.Kind
	}{
		{one(s.Source != nil), []wire.Kind{wire.Kind_SOURCE, wire.Kind_LIVE, wire.Kind_SUB, wire.Kind_PROXY, wire.Kind_SVC}},
		{len(s.Files), []wire.Kind{wire.Kind_KEYWORD}},
		{one(s.Note != nil), []wire.Kind{wire.Kind_NOTE}},
		{one(s.Head != nil), []wire.Kind{wire.Kind_HEAD, wire.Kind_HIDDEN, wire.Kind_PART}},
		{len(s.Members), []wire.Kind{wire.Kind_MEMBER}},
		{one(len(s.Sealed) != 0), []wire.Kind{wire.Kind_FRIEND}},
		{one(s.Anon != nil), []wire.Kind{wire.Kind_ANON, wire.Kind_GATE}},
		{len(s.Aliases), []wire.Kind{wire.Kind_ALIAS}},
		{len(s.Names), []wire.Kind{wire.Kind_NAME, wire.Kind_CLAIM}},
		{len(s.Mail), []wire.Kind{wire.Kind_MAIL}},
	}
	var results []wire.StoreResult
	ofKind := false
	for _, f := range fields {
		mine := slices.Contains(f.kinds, kind)
		ofKind = ofKind || mine && f.count > 0
		for range f.count {
			result := wire.StoreResult_REJECTED
			if mine && len(results) < 256 {
				result = wire.StoreResult_DECLINED
			}
			results = append(results, result)
		}
	}
	if !ofKind {
		return nil, protocol.ErrMalformed
	}
	return results, nil
}

func one(present bool) int {
	if present {
		return 1
	}
	return 0
}

// signedKind reports a kind whose Store checks records under Store.signer
// when present, so a signer not 32 bytes is Error{MALFORMED} (§10.7);
// SOURCE and the kinds stored like it, FRIEND and MAIL ignore it.
func signedKind(kind wire.Kind) bool {
	switch kind {
	case wire.Kind_NONE, wire.Kind_SOURCE, wire.Kind_LIVE, wire.Kind_SUB, wire.Kind_FRIEND, wire.Kind_MAIL, wire.Kind_PROXY, wire.Kind_SVC:
		return false
	}
	return kind <= wire.Kind_SVC
}
