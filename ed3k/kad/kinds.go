package kad

import (
	"time"

	wire "mymule/ed3k/proto"
)

// Every ROUTER stores, checks and returns every record kind of version 1,
// whether or not it implements the extension the kind belongs to (§10.3,
// §13.1; review E1). kindRules holds what differs per kind; the content
// checks are in content.go. An index node stores the core kinds only and
// answers the others as not responsible, so clients find those in Kad (§11).

// shape is how the records of a target are held.
type shape uint8

const (
	// shapePeer: bound to the connection, one record per node ID.
	shapePeer shape = iota + 1
	// shapeAuthor: signed, one record per publisher key.
	shapeAuthor
	// shapeSingle: signed, one record per target whichever key signed it.
	shapeSingle
	// shapePlaced: signed; per entry (file, set, claim tuple or zone) at most
	// keepPerFile records, placed by the site rank of §10.8.
	shapePlaced
	// shapeMail: sealed bytes in arrival order (mail.md §4).
	shapeMail
)

// heldClass is a row of ip-diversity.md §2.4 counted over all targets.
type heldClass uint8

const (
	heldNone heldClass = iota
	heldHead           // HEAD and HIDDEN together
	heldGate
	heldName
	heldMail
	heldProxy
	heldService
)

type kindRule struct {
	shape    shape
	lifetime time.Duration
	// max is the target's room: records, or entries of a placed kind
	// (KEYWORD: recordStore.levelSize instead).
	max int
	// host and site bound a target's records from one publisher address
	// (ip-diversity.md §2.4); 0 = no such row.
	host, site int
	// perKey and perSite bound the entries of a placed kind under a target.
	perKey, perSite int
	// held, heldHost and heldSite bound the records over all targets.
	held               heldClass
	heldHost, heldSite int
	// page is the most records of one answer.
	page int
}

const day = 24 * time.Hour

var kindRules = [...]kindRule{
	wire.Kind_SOURCE:  {shape: shapePeer, lifetime: 5 * time.Hour, max: 10000, host: 8, site: 32, page: 100},
	wire.Kind_KEYWORD: {shape: shapePlaced, lifetime: 7 * day, perKey: 1000, perSite: 2000, page: 100},
	wire.Kind_NOTE:    {shape: shapeAuthor, lifetime: 7 * day, max: 64, host: 4, site: 8, page: 100},
	wire.Kind_HEAD:    {shape: shapeSingle, lifetime: 7 * day, max: 1, held: heldHead, heldHost: 1024, heldSite: 4096, page: 1},
	wire.Kind_MEMBER:  {shape: shapePlaced, lifetime: 7 * day, max: 64, perKey: 4, perSite: 16, page: 16},
	wire.Kind_LIVE:    {shape: shapePeer, lifetime: 10 * time.Minute, max: 10000, host: 8, site: 32, page: 100},
	wire.Kind_SUB:     {shape: shapePeer, lifetime: time.Hour, max: 10000, host: 8, site: 32, page: 100},
	wire.Kind_HIDDEN:  {shape: shapeSingle, lifetime: 7 * day, max: 1, held: heldHead, heldHost: 1024, heldSite: 4096, page: 1},
	wire.Kind_PART:    {shape: shapeAuthor, lifetime: 7 * day, max: 1024, host: 8, site: 32, page: 16},
	wire.Kind_FRIEND:  {shape: shapePeer, lifetime: 5 * time.Hour, max: 32, host: 4, site: 8, page: 32},
	wire.Kind_ANON:    {shape: shapeAuthor, lifetime: 5 * time.Hour, max: 64, host: 4, site: 8, page: 100},
	wire.Kind_GATE:    {shape: shapeSingle, lifetime: time.Hour, max: 1, held: heldGate, heldHost: 64, heldSite: 256, page: 1},
	wire.Kind_ALIAS:   {shape: shapePlaced, lifetime: 7 * day, max: 64, perKey: 2, perSite: 8, page: 16},
	wire.Kind_NAME:    {shape: shapeSingle, lifetime: 7 * day, max: 1, held: heldName, heldHost: 1024, heldSite: 4096, page: 1},
	wire.Kind_CLAIM:   {shape: shapePlaced, lifetime: 7 * day, max: 64, perKey: 2, perSite: 8, page: 16},
	wire.Kind_MAIL:    {shape: shapeMail, lifetime: 8 * day, max: 4096, host: 256, site: 512, held: heldMail, heldHost: 4096, heldSite: 16384, page: 256},
	wire.Kind_PROXY:   {shape: shapePeer, lifetime: day, max: 64, host: 4, site: 8, held: heldProxy, heldHost: 64, heldSite: 256, page: 100},
	wire.Kind_SVC:     {shape: shapePeer, lifetime: 5 * time.Hour, max: 64, host: 4, site: 8, held: heldService, heldHost: 64, heldSite: 256, page: 100},
}

// ruleOf returns the rule of a version-1 kind, the zero rule otherwise.
func ruleOf(kind wire.Kind) kindRule {
	if kind < 0 || int(kind) >= len(kindRules) {
		return kindRule{}
	}
	return kindRules[kind]
}

func known(kind wire.Kind) bool  { return ruleOf(kind).shape != 0 }
func placed(kind wire.Kind) bool { return ruleOf(kind).shape == shapePlaced }

// signedKind reports a kind whose Store checks records under Store.signer
// when present, so a signer not 32 bytes is Error{MALFORMED} (§10.7);
// SOURCE and the kinds stored like it, FRIEND, MAIL, PROXY and SVC ignore it.
func signedKind(kind wire.Kind) bool {
	switch ruleOf(kind).shape {
	case shapeAuthor, shapeSingle, shapePlaced:
		return true
	}
	return false
}

// signerRequired: a Store of these kinds without signer is REJECTED per
// record (hops.md §4.3, hidden-set.md §3).
func signerRequired(kind wire.Kind) bool {
	return kind == wire.Kind_ANON || kind == wire.Kind_GATE || kind == wire.Kind_HIDDEN
}

// adKind: a source record that carries a signed ad (proxy.md §9, service.md §5.1).
func adKind(kind wire.Kind) bool { return kind == wire.Kind_PROXY || kind == wire.Kind_SVC }

// sited: KadAnswer.sites carries the count the answer is ordered by (§10.8).
func sited(kind wire.Kind) bool { return placed(kind) && kind != wire.Kind_KEYWORD }

// evictable: a record a full router may delete before its end when its
// target is out of zone (§10.8).
func evictable(kind wire.Kind) bool {
	switch kind {
	case wire.Kind_HEAD, wire.Kind_HIDDEN, wire.Kind_PART, wire.Kind_NAME, wire.Kind_MAIL:
		return false
	}
	return true
}
