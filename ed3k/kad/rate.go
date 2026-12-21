package kad

import (
	"net/netip"
	"sync"
	"time"

	wire "mymule/ed3k/proto"
)

// storeRate bounds the records one host address stores per kind (review
// K27): each signed one costs a strict Ed25519 verification (§11 Load). A
// sender over its rate gets BUSY (§10.3). The rate is local policy; an
// index node takes all of a client's records, some 50,000 for 10,000 files
// (§11 Load), so it allows ten times the rate and a burst of all of them at
// once (review K44). A router sees a fraction of each publisher's records.
type storeRate struct {
	mu      sync.Mutex
	index   bool
	buckets map[rateKey]*rateBucket
}

type rateKey struct {
	host netip.Prefix
	kind wire.Kind
}

type rateBucket struct {
	tokens float64
	at     time.Time
}

const (
	storeRatePerSecond = 200  // records per second per host and kind
	storeRateBurst     = 2000 // records a quiet host may send at once
	indexRatePerSecond = 2000
	indexRateBurst     = 60000
	maxRateBuckets     = 8192
)

func (r *storeRate) limits() (perSecond, burst float64) {
	if r.index {
		return indexRatePerSecond, indexRateBurst
	}
	return storeRatePerSecond, storeRateBurst
}

func (r *storeRate) allow(ip netip.Addr, kind wire.Kind, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	perSecond, burst := r.limits()
	key := rateKey{groups(ip).host, kind}
	b := r.buckets[key]
	if b == nil {
		if r.buckets == nil {
			r.buckets = make(map[rateKey]*rateBucket)
		}
		if len(r.buckets) >= maxRateBuckets {
			r.prune(now)
		}
		b = &rateBucket{tokens: burst, at: now}
		r.buckets[key] = b
	}
	if elapsed := now.Sub(b.at); elapsed > 0 {
		b.tokens = min(burst, b.tokens+elapsed.Seconds()*perSecond)
		b.at = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// prune forgets the hosts whose bucket has filled again, and if none has,
// an arbitrary one: a forgotten host starts again with a full bucket.
func (r *storeRate) prune(now time.Time) {
	perSecond, burst := r.limits()
	for key, b := range r.buckets {
		if b.tokens+now.Sub(b.at).Seconds()*perSecond >= burst {
			delete(r.buckets, key)
		}
	}
	for key := range r.buckets {
		if len(r.buckets) < maxRateBuckets {
			break
		}
		delete(r.buckets, key)
	}
}
