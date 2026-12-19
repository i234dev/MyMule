package node

import (
	"context"
	"time"
)

// The node's one sleep detector (review N32, K25): a timer on its own
// goroutine, so a slow maintenance round or lookup never looks like sleep.
// Resume from sleep is a timer firing more than 2 min late (§10.2 Own
// network down) and a local network signal (§9.2 Address moved).
const (
	sleepTick = 10 * time.Second
	sleepLate = 2 * time.Minute
)

// sleptBetween reports a timer due interval after the last one firing more
// than sleepLate late, by the monotonic or by the wall-clock time between
// them: the monotonic clock stops while the host sleeps (Linux, macOS,
// Windows), so only the wall clock shows the gap there.
func sleptBetween(monotonic, wall, interval time.Duration) bool {
	return max(monotonic, wall) > interval+sleepLate
}

// watchSleep runs the detector until ctx ends.
func (n *Node) watchSleep(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now()
		if sleptBetween(now.Sub(last), now.Round(0).Sub(last.Round(0)), interval) {
			n.resumed(now)
		}
		last = now
	}
}

// resumer is the hook of a Kad table told of resume from sleep (§10.2 Own
// network down: restart the 2 min silence, void the failed sites, spread
// the maintenance due). kad.Table implements it as Resumed.
type resumer interface{ Resumed(now time.Time) }

// resumed hands resume from sleep to NAT observation, as a local network
// signal in both families, and to Kad's table of each family.
func (n *Node) resumed(now time.Time) {
	for _, v6 := range []bool{false, true} {
		n.observed.Signal(v6, now)
		if t, ok := any(n.routing.Table(v6)).(resumer); ok {
			t.Resumed(now)
		}
	}
}
