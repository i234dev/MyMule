package nat

import "time"

// ratePeriod counts events of one key in the minute since start.
type ratePeriod struct {
	start time.Time
	count uint8
}

type rateStart[K comparable] struct {
	key   K
	start time.Time
}

// rateWindow keeps per-key counts over one minute in a bounded map. When
// full, the key whose minute started first is evicted, so a flood of new
// keys (cheap with IPv6 /64s) never turns every check into BUSY (review
// N23); at worst it resets the oldest count.
type rateWindow[K comparable] struct {
	limit   int
	periods map[K]ratePeriod
	order   []rateStart[K] // by start, oldest first
}

func newRateWindow[K comparable](limit int) rateWindow[K] {
	return rateWindow[K]{limit: limit, periods: make(map[K]ratePeriod)}
}

// expire drops the periods whose minute ended.
func (w *rateWindow[K]) expire(now time.Time) {
	for len(w.order) > 0 && now.Sub(w.order[0].start) >= time.Minute {
		w.popOldest()
	}
}

func (w *rateWindow[K]) popOldest() {
	e := w.order[0]
	w.order[0] = rateStart[K]{}
	w.order = w.order[1:]
	if p, ok := w.periods[e.key]; ok && p.start.Equal(e.start) {
		delete(w.periods, e.key)
	}
}

// count is the number of events of key in its current minute.
func (w *rateWindow[K]) count(key K, now time.Time) uint8 {
	p, ok := w.periods[key]
	if !ok || now.Sub(p.start) >= time.Minute {
		return 0
	}
	return p.count
}

// charge counts one event of key, evicting the oldest key when full.
func (w *rateWindow[K]) charge(key K, now time.Time) {
	p, ok := w.periods[key]
	if !ok || now.Sub(p.start) >= time.Minute {
		for len(w.periods) >= w.limit && len(w.order) > 0 {
			w.popOldest()
		}
		p = ratePeriod{start: now}
		w.order = append(w.order, rateStart[K]{key, now})
	}
	if p.count < 255 {
		p.count++
	}
	w.periods[key] = p
}

// len reports the keys held.
func (w *rateWindow[K]) len() int { return len(w.periods) }
