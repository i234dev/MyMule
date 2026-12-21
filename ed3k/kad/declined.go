package kad

import (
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

// declineStore answers a Store of a declined kind: one DECLINED per record,
// in field order, every record after the 256th REJECTED (§10.3); a Store
// with no record at all is Error{MALFORMED}. http, links, file_names, proxy
// and service belong to the source record and get no entry.
func declineStore(s *wire.Store) ([]wire.StoreResult, error) {
	count := len(s.Files) + len(s.Members) + len(s.Aliases) + len(s.Names) + len(s.Mail)
	for _, present := range []bool{s.Source != nil, s.Note != nil, s.Head != nil, len(s.Sealed) != 0, s.Anon != nil} {
		if present {
			count++
		}
	}
	if count == 0 {
		return nil, protocol.ErrMalformed
	}
	results := make([]wire.StoreResult, count)
	for i := range results {
		results[i] = wire.StoreResult_DECLINED
		if i >= 256 {
			results[i] = wire.StoreResult_REJECTED
		}
	}
	return results, nil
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
