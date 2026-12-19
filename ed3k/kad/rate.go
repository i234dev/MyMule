package kad

import (
	"net/netip"
	"sync"
	"time"

	wire "mymule/ed3k/proto"
)

// storeRate bounds the records one host address stores per kind (review
// K27): each signed one costs a strict Ed25519 verification (§11 Load). A
// sender over its rate gets BUSY (§10.3).
type storeRate struct {
	mu      sync.Mutex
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
	maxRateBuckets     = 8192
)

func (r *storeRate) allow(ip netip.Addr, kind wire.Kind, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := rateKey{groups(ip).host, kind}
	b := r.buckets[key]
	if b == nil {
		if r.buckets == nil {
			r.buckets = make(map[rateKey]*rateBucket)
		}
		if len(r.buckets) >= maxRateBuckets {
			r.prune(now)
		}
		b = &rateBucket{tokens: storeRateBurst, at: now}
		r.buckets[key] = b
	}
	if elapsed := now.Sub(b.at); elapsed > 0 {
		b.tokens = min(storeRateBurst, b.tokens+elapsed.Seconds()*storeRatePerSecond)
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
	for key, b := range r.buckets {
		if b.tokens+now.Sub(b.at).Seconds()*storeRatePerSecond >= storeRateBurst {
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
