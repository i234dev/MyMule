package node

import (
	"context"

	"mymule/ed3k/nat"
	"mymule/ed3k/transport"
)

// traversal holds the NAT traversal state of a node (§8.3, §9.5).
type traversal struct {
	inbox *nat.ProbeInbox
}

func (t *traversal) init(ctx context.Context, probes <-chan transport.Probe, named bool) {
	t.inbox = nat.NewProbeInbox(ctx, probes, named)
}
