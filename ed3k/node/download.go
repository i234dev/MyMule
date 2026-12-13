package node

import (
	"context"
	"errors"
	"io"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/internal/endpoint"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transfer"
)

// Sources asks both routing tables for direct sources. Every resulting
// candidate still has to authenticate before any data is requested.
func (n *Node) Sources(ctx context.Context, root filehash.Digest) ([]kad.Contact, error) {
	contacts, _, err := n.discover(ctx, root)
	return contacts, err
}

func (n *Node) discover(ctx context.Context, root filehash.Digest) ([]kad.Contact, []relayRoute, error) {
	var routes []relayRoute
	seen := map[kad.Contact]bool{}
	var out []kad.Contact
	var errs []error
	for _, v6 := range []bool{false, true} {
		results, err := n.Lookup(ctx, &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: root[:16], Search: &wire.Query{}}, v6, nil)
		if err != nil {
			errs = append(errs, err)
		}
		for _, c := range n.config.Indexes {
			if c.Endpoint.Addr().Is6() != v6 {
				continue
			}
			answer, e := n.index(ctx, c, &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: root[:16], Search: &wire.Query{}})
			if e != nil {
				errs = append(errs, e)
				continue
			}
			results = append(results, kad.Result{Contact: c, Answer: answer})
		}
		for _, r := range results {
			for _, p := range r.Answer.Sources {
				if len(p.Id) != 16 || kad.ID(p.Id) == n.id {
					continue
				}
				if len(routes) < 48 {
					routes = append(routes, n.routes(p)...)
				}
				for _, raw := range [][]byte{p.Ep6, p.Ep4} {
					ep, err := endpoint.Parse(raw)
					if err != nil || !endpoint.Allowed(ep, n.config.NetworkName != "") {
						continue
					}
					c := kad.Contact{ID: kad.ID(p.Id), Endpoint: ep}
					if !seen[c] {
						out = append(out, c)
						seen[c] = true
					}
				}
			}
		}
	}
	return out, routes, errors.Join(errs...)
}

// Resume reopens the staging file's missing ranges from authenticated sources.
// A queued source is redialled only after its advertised recheck interval.
func (n *Node) Resume(ctx context.Context, sources []kad.Contact, root filehash.Digest, size uint64, dst transfer.Storage, legacy io.ReaderAt) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(n.ctx, cancel)
	defer stop()
	var routes []relayRoute
	if len(sources) == 0 && size > 0 {
		var err error
		sources, routes, err = n.discover(ctx, root)
		if err != nil && len(sources) == 0 && len(routes) == 0 {
			return err
		}
	}
	for {
		var sessions []*protocol.Session
		seen := map[kad.ID]bool{}
		for _, c := range sources[:min(48, len(sources))] {
			if seen[c.ID] || c.ID == n.id {
				continue
			}
			trial, end := context.WithTimeout(ctx, 5*time.Second)
			s, err := n.Connect(trial, c)
			end()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err == nil {
				sessions = append(sessions, s)
				seen[c.ID] = true
			}
			if len(sessions) == 16 {
				break
			}
		}
		for _, r := range routes {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if len(sessions) >= 16 {
				break
			}
			if seen[r.target] {
				continue
			}
			trial, end := context.WithTimeout(ctx, 15*time.Second)
			s, err := n.Punch(trial, r.via, r.target)
			end()
			if err == nil {
				sessions = append(sessions, s)
				seen[r.target] = true
			}
		}
		if len(sessions) == 0 && size > 0 {
			return transfer.ErrIncomplete
		}
		err := n.downloads.Assemble(ctx, sessions, root, size, dst, legacy)
		var q *transfer.Queued
		if !errors.As(err, &q) || q.Recheck <= 0 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(q.Recheck):
		}
	}
}
