package kad

import (
	"math"
	"net/netip"
	"sync"
	"time"

	wire "mymule/ed3k/proto"
)

// storeRate bounds the requests of one address per kind (§10.3: requests
// accepted per source address and kind are local policy). For stores it
// counts records, each a strict Ed25519 verification for a signed one (§11
// Load; review K27); a sender over it gets BUSY. For searches (search set)
// it counts searches run against the store, each a pass over a target;
// one over it gets Error{BUSY} with retry_after.
//
// An address is counted in its host, its site and its block (ip-diversity.md
// §1), each with a bucket of its own: cycling through the /64s of one /48 or
// the /48s of one /32 gains a sender nothing beyond its site's or block's
// rate (internal review 6, kad 3). A bucket first seen starts with a small
// burst, which grows at the bucket's rate to its full burst while the
// address stays quiet, so a new address cannot spend a full burst at once.
//
// An index node takes all of a client's records, some 50,000 for 10,000 files
// (§11 Load), so it allows ten times the rate and a far larger burst (review
// K44); a client's first 50,000 take some 25 s. A router sees a fraction of
// each publisher's records.
type storeRate struct {
	mu      sync.Mutex
	index   bool
	search  bool
	buckets map[rateKey]*rateBucket
	sizes   [rateLevels]int
	pruned  [rateLevels]time.Time
}

// The levels an address is counted in.
const (
	levelHost = iota
	levelSite
	levelBlock
	rateLevels
)

type rateKey struct {
	// prefix is the address's host, site or block; the zero prefix is the
	// shared bucket of the level, for addresses not given one of their own
	// while the level's buckets are all in use.
	prefix netip.Prefix
	level  uint8
	kind   wire.Kind
}

type rateBucket struct {
	tokens float64
	at     time.Time
}

type rateParams struct {
	perSecond, start, burst float64
}

const (
	storeRatePerSecond = 200  // records per second per host and kind
	storeRateStart     = 300  // records a host not seen before may send at once: one full Store
	storeRateBurst     = 2000 // records a quiet host may send at once
	indexRatePerSecond = 2000
	indexRateStart     = 2000
	indexRateBurst     = 60000
	// A site gets siteRate and a block blockRate times a host's rate,
	// start and burst.
	siteRate  = 4
	blockRate = 16
	// Searches run against the store per second per host and kind.
	searchPerSecond      = 5
	searchStart          = 20
	searchBurst          = 50
	indexSearchPerSecond = 20
	indexSearchStart     = 50
	indexSearchBurst     = 200
	maxRateBuckets       = 8192 // per level
)

func (r *storeRate) params() (levels [rateLevels]rateParams) {
	host := rateParams{storeRatePerSecond, storeRateStart, storeRateBurst}
	switch {
	case r.search && r.index:
		host = rateParams{indexSearchPerSecond, indexSearchStart, indexSearchBurst}
	case r.search:
		host = rateParams{searchPerSecond, searchStart, searchBurst}
	case r.index:
		host = rateParams{indexRatePerSecond, indexRateStart, indexRateBurst}
	}
	for level, factor := range [rateLevels]float64{1, siteRate, blockRate} {
		levels[level] = rateParams{host.perSecond * factor, host.start * factor, host.burst * factor}
	}
	return levels
}

// allow takes one request of kind from ip if its host, site and block all
// have room, and reports whether it did.
func (r *storeRate) allow(ip netip.Addr, kind wire.Kind, now time.Time) bool {
	return r.take(ip, kind, now) == 0
}

// take takes one request of kind from ip and returns 0, or, over a rate,
// takes nothing and returns how long until the request would fit.
func (r *storeRate) take(ip netip.Addr, kind wire.Kind, now time.Time) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	params := r.params()
	g := groups(ip)
	var buckets [rateLevels]*rateBucket
	prefixes := [rateLevels]netip.Prefix{g.host, g.site, g.block}
	// The widest first: an address whose block or site is over its rate gets
	// no bucket of its own, so cycling through one site's hosts can't use up
	// the level's buckets for everyone (internal review 7, M5).
	for level := rateLevels - 1; level >= 0; level-- {
		p := params[level]
		b := r.bucket(rateKey{prefixes[level], uint8(level), kind}, p, now)
		if elapsed := now.Sub(b.at); elapsed > 0 {
			b.tokens = min(p.burst, b.tokens+elapsed.Seconds()*p.perSecond)
			b.at = now
		}
		if b.tokens < 1 {
			return time.Duration(math.Ceil((1 - b.tokens) / p.perSecond * float64(time.Second)))
		}
		buckets[level] = b
	}
	for _, b := range buckets {
		b.tokens--
	}
	return 0
}

// bucket returns the bucket of key, making one with the level's start if
// there is room. A full level first forgets the buckets holding the start
// or more: one made anew gains nothing by it, and a sender must keep spending
// to keep a bucket occupied. It never forgets one still drained: an address whose bucket is forgotten would come back with
// tokens it has spent. While the level holds only drained buckets, an
// address without one shares the level's bucket for all such addresses.
func (r *storeRate) bucket(key rateKey, p rateParams, now time.Time) *rateBucket {
	if b := r.buckets[key]; b != nil {
		return b
	}
	if r.buckets == nil {
		r.buckets = make(map[rateKey]*rateBucket)
	}
	if r.sizes[key.level] >= maxRateBuckets && (now.Sub(r.pruned[key.level]) >= time.Second || now.Before(r.pruned[key.level])) {
		// At most once a second: a level full of drained buckets is not
		// walked again for every new address.
		r.pruned[key.level] = now
		r.prune(key.level, p, now)
	}
	if r.sizes[key.level] >= maxRateBuckets {
		key.prefix = netip.Prefix{}
		if b := r.buckets[key]; b != nil {
			return b
		}
	} else {
		r.sizes[key.level]++
	}
	b := &rateBucket{tokens: p.start, at: now}
	r.buckets[key] = b
	return b
}

// prune forgets the buckets of a level holding their start or more.
func (r *storeRate) prune(level uint8, p rateParams, now time.Time) {
	for key, b := range r.buckets {
		if key.level == level && key.prefix.IsValid() && b.tokens+now.Sub(b.at).Seconds()*p.perSecond >= p.start {
			delete(r.buckets, key)
			r.sizes[level]--
		}
	}
}
