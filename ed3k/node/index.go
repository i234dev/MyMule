package node

import (
	"context"
	"errors"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

func (n *Node) index(ctx context.Context, c kad.Contact, r *wire.KadRequest) (*wire.KadAnswer, error) {
	return n.routing.QueryIndex(ctx, r, c, func(ctx context.Context, c kad.Contact) (*protocol.Session, func(), error) {
		s, err := n.Connect(ctx, c)
		return s, nil, err
	})
}

// Announce sends the supplied file target to explicitly configured indexes.
// Index nodes learn the source address from the authenticated connection.
func (n *Node) Announce(ctx context.Context, root filehash.Digest) error {
	var failures []error
	for _, c := range n.config.Indexes {
		r := &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: root[:16], Store: &wire.Store{Source: n.sourcePeer()}}
		answer, err := n.index(ctx, c, r)
		if err == nil && (len(answer.Results) > 1 || len(answer.Results) == 1 && answer.Results[0] != wire.StoreResult_STORED) {
			err = errors.New("ed3k: source declined")
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// Coalesce address and reservation changes without blocking the network loop.
func (n *Node) refreshShares() {
	select {
	case n.refresh <- struct{}{}:
	default:
	}
}

// Advertise refreshes shares for the lifetime of the supplied context.
func (n *Node) Advertise(ctx context.Context, roots []filehash.Digest, report func(error)) {
	if len(n.config.Indexes) == 0 || len(roots) == 0 {
		return
	}
	nextName := make(map[filehash.Digest]time.Time)
	ticker := time.NewTicker(4 * time.Hour)
	defer ticker.Stop()
	for {
		for _, root := range roots {
			if ctx.Err() != nil || n.ctx.Err() != nil {
				return
			}
			if n.uploads.Info(root) == nil {
				continue
			}
			if n.config.PublishNames && !time.Now().Before(nextName[root]) {
				if err := n.PublishName(ctx, root); err == nil {
					nextName[root] = time.Now().Add(20 * time.Hour)
				} else if report != nil {
					report(err)
				}
			}
			if err := n.Announce(ctx, root); err != nil && report != nil {
				report(err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-n.ctx.Done():
			return
		case <-ticker.C:
		case <-n.refresh:
			select {
			case <-ctx.Done():
				return
			case <-n.ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			select {
			case <-n.refresh:
			default:
			}
		}
	}
}
