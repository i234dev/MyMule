package kad

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
)

// Connect authenticates a candidate at its endpoint. The caller provides
// connection reuse and returns a release function for the borrowed session.
type Connect func(context.Context, Contact) (*protocol.Session, func(), error)

type Result struct {
	Contact Contact
	Answer  *wire.KadAnswer
}

type candidate struct {
	contact  Contact
	position ID
	asked    bool
	result   *wire.KadAnswer
	router   bool
}

// Lookup walks one family using table contacts and supplied bootstrap peers.
// It returns the family's closest set (§10.4).
func (n *Node) Lookup(ctx context.Context, request *wire.KadRequest, ipv6 bool, seeds []Contact, connect Connect) ([]Result, error) {
	set, err := n.LookupSet(ctx, request, ipv6, seeds, connect)
	return set.Closest, err
}

// LookupResult is what a lookup in one family ends with (§10.4).
type LookupResult struct {
	// Closest is the closest set: up to R verified ROUTERs that answered,
	// for a kind also responsible, closest first, within the limits of
	// ip-diversity.md §2.3.
	Closest []Result
	// Further are responsible ROUTERs the walk asked past the closest
	// set's furthest member (α, minimum walk) that answered, closest
	// first; Unqueried the candidates there it never asked. Both stay
	// within the diversity limits counted over the set plus them, for the
	// further nodes of §10.4 Declined stores.
	Further   []Result
	Unqueried []Contact
}

// LookupSet is Lookup returning the further nodes of §10.4 Declined stores
// beside the closest set.
func (n *Node) LookupSet(ctx context.Context, request *wire.KadRequest, ipv6 bool, seeds []Contact, connect Connect) (LookupResult, error) {
	if request == nil || connect == nil {
		return LookupResult{}, protocol.ErrMalformed
	}
	if err := validateRequest(request); err != nil {
		return LookupResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	target := ID(request.Target)
	r := proto.CloneOf(request)
	r.Want = 1
	if ipv6 {
		r.Want = 2
	}
	setSize, minimum := 4, 5
	if request.Store != nil {
		setSize, minimum = 8, 9
	}
	table := n.Table(ipv6)
	table.touched(target, time.Now())
	var candidates []*candidate
	seen := make(map[Contact]bool)
	add := func(c Contact) {
		if len(candidates) >= 1024 || c.ID == n.config.ID || seen[c] || c.Endpoint.Addr().Is6() != ipv6 || !endpoint.Allowed(c.Endpoint, n.config.Named) {
			return
		}
		seen[c] = true
		candidates = append(candidates, &candidate{contact: c, position: RoutingID(c.ID, c.Endpoint.Addr(), n.config.Named)})
	}
	for _, c := range table.Closest(target, 64) {
		add(c)
	}
	table.Learned(seeds, time.Now())
	for _, c := range seeds {
		add(c)
	}
	answered := make(map[ID]bool)
	sortCandidates := func() {
		slices.SortStableFunc(candidates, func(a, b *candidate) int {
			if closer(a.position, b.position, target) {
				return -1
			}
			if a.position == b.position {
				return 0
			}
			return 1
		})
	}
walk:
	for ctx.Err() == nil {
		sortCandidates()
		closest := closestAnswers(candidates, setSize, setSize/2, table, r.Kind)
		var queue []*candidate
		var limits diversity
		var picked = make(map[ID]bool)
		for _, c := range candidates {
			if picked[c.contact.ID] {
				continue
			}
			if c.asked && !slices.Contains(closest, c) {
				continue
			}
			if !table.exempt(c.contact.Endpoint) && !limits.add(groups(c.contact.Endpoint.Addr()), 2, setSize/2) {
				continue
			}
			picked[c.contact.ID] = true
			if c.asked || answered[c.contact.ID] {
				continue
			}
			if len(closest) == setSize && !closer(c.position, closest[len(closest)-1].position, target) {
				if len(answered) < minimum && len(queue) == 0 {
					queue = append(queue, c)
				}
				break
			}
			queue = append(queue, c)
			if len(queue) == 3 {
				break
			}
		}
		if len(queue) == 0 {
			break
		}
		type reply struct {
			source   *candidate
			answer   *wire.KadAnswer
			router   bool
			contacts []Contact
		}
		results := make(chan reply, len(queue))
		for _, c := range queue {
			c.asked = true
			go func() {
				answer, router, contacts := n.query(ctx, r, c.contact, connect)
				results <- reply{c, answer, router, contacts}
			}()
		}
		for range queue {
			var response reply
			select {
			case response = <-results:
			case <-ctx.Done():
				break walk
			}
			if response.answer == nil {
				continue
			}
			response.source.result, response.source.router = response.answer, response.router
			answered[response.source.contact.ID] = true
			table.Learned(response.contacts, time.Now())
			for _, c := range response.contacts {
				add(c)
			}
		}
	}
	// Contacts added since the last sort, when the walk ended on its
	// deadline or cancellation, are put in order too: closestAnswers,
	// Further and Unqueried assume distance order (review router 8).
	sortCandidates()
	selected := closestAnswers(candidates, setSize, setSize/2, table, r.Kind)
	var out LookupResult
	var limits diversity
	inSet := make(map[ID]bool)
	for _, c := range selected {
		out.Closest = append(out.Closest, Result{c.contact, c.result})
		inSet[c.contact.ID] = true
		if !table.exempt(c.contact.Endpoint) {
			limits.add(groups(c.contact.Endpoint.Addr()), 2, setSize/2)
		}
	}
	if len(selected) > 0 {
		furthest := selected[len(selected)-1].position
		for _, c := range candidates {
			if inSet[c.contact.ID] || !closer(furthest, c.position, target) {
				continue
			}
			further := c.result != nil && c.router && c.result.Responsible
			if !further && (c.asked || answered[c.contact.ID]) {
				continue
			}
			if !table.exempt(c.contact.Endpoint) && !limits.add(groups(c.contact.Endpoint.Addr()), 2, setSize/2) {
				continue
			}
			inSet[c.contact.ID] = true
			if further {
				out.Further = append(out.Further, Result{c.contact, c.result})
			} else {
				out.Unqueried = append(out.Unqueried, c.contact)
			}
		}
	}
	return out, ctx.Err()
}

// Ask sends one request to one contact outside a lookup: a batch of §10.4
// to a closest-set member, or a store to a further node (§10.4 Declined
// stores). It counts failed attempts as a lookup's query does (§10.2). The
// answer of a node not responsible carries no records (§10.3); router
// reports its Hello saying ROUTER and nat = 1. An Error answer comes back
// as a *protocol.RemoteError.
func (n *Node) Ask(ctx context.Context, request *wire.KadRequest, c Contact, connect Connect) (answer *wire.KadAnswer, router bool, err error) {
	if request == nil || connect == nil || validateRequest(request) != nil {
		return nil, false, protocol.ErrMalformed
	}
	answer, router, _, err, _ = n.ask(ctx, request, c, connect, false)
	if answer == nil && err == nil {
		err = errNoAnswer
	}
	return answer, router, err
}

var errNoAnswer = errors.New("ed3k kad: no valid answer")

func closestAnswers(candidates []*candidate, n, block int, table *Table, kind wire.Kind) []*candidate {
	// Candidate order already follows distance. At most one authenticated
	// endpoint from a given node ID enters this family's closest set.
	seen := make(map[ID]bool)
	var limits diversity
	var out []*candidate
	for _, c := range candidates {
		if c.result == nil || !c.router || kind != wire.Kind_NONE && !c.result.Responsible || seen[c.contact.ID] {
			continue
		}
		if !table.exempt(c.contact.Endpoint) && !limits.add(groups(c.contact.Endpoint.Addr()), 2, block) {
			continue
		}
		seen[c.contact.ID] = true
		out = append(out, c)
		if len(out) == n {
			break
		}
	}
	return out
}

func (n *Node) query(ctx context.Context, r *wire.KadRequest, c Contact, connect Connect) (result *wire.KadAnswer, isRouter bool, found []Contact) {
	result, isRouter, found, _, _ = n.ask(ctx, r, c, connect, false)
	return result, isRouter, found
}

// ask sends one KadRequest. A check dial of a table contact (§10.2
// Maintenance) is verified by its Hello saying ROUTER and nat = 1 even if the
// request then fails, and a check dial closed with BUSY is no failed attempt.
// An Error answer comes back as answerErr, a *protocol.RemoteError (review
// K17). raw counts the records of the answer as sent, before any is dropped
// here: a search pages on with it (§10.3 offset, review K30).
//
// connect may hand back the peer's kept connection in the family whatever
// its remote address: it carries the requests of both sides, whichever
// opened it (§4.6, review K33). Only one this node dialled to the contact's
// endpoint verifies the contact.
func (n *Node) ask(ctx context.Context, r *wire.KadRequest, c Contact, connect Connect, check bool) (result *wire.KadAnswer, isRouter bool, found []Contact, answerErr error, raw int) {
	attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	session, release, err := connect(attempt, c)
	penalty, verified, dialled := false, false, true
	var remote *protocol.RemoteError
	defer func() {
		table := n.Table(c.Endpoint.Addr().Is6())
		switch {
		case verified:
			table.report(c, true, time.Now())
		case check && busyClose(err):
		case penalty:
			table.outcome(ctx, c, nil, err, dialled)
		default:
			table.outcome(ctx, c, result, err, dialled)
		}
	}()
	if release != nil {
		defer release()
	}
	if err != nil || session == nil || session.PeerNodeID() != c.ID {
		return nil, false, nil, nil, 0
	}
	observed, err := endpoint.UDP(session.RemoteAddr())
	if err != nil || observed.Addr().Is6() != c.Endpoint.Addr().Is6() {
		return nil, false, nil, nil, 0
	}
	table := n.Table(observed.Addr().Is6())
	dialIn := false
	switch {
	case session.Initiated() && observed == c.Endpoint:
		table.ObserveOutbound(session, time.Now())
		verified = check && routerHello(session)
	case session.Initiated():
		// Kept connection dialled to another endpoint of the peer: it
		// says nothing of this one.
		dialled = false
	default:
		// The contact's own connection carries the request (§4.6). A
		// ROUTER known only from it gets the one-off outbound check that
		// can insert it (§10.2 Contacts that dialled in), once this
		// request has finished on the inbound connection (review K31).
		dialled = false
		dialIn = routerHello(session) && !table.holds(c.ID)
	}
	reply := new(wire.KadAnswer)
	var signed signedEncodings
	err = session.RequestChecked(attempt, r, reply, true, func(raw []byte) error {
		for field := range byteFields(raw) {
			switch field.number {
			case 6:
				signed.files = append(signed.files, field.value)
			case 7:
				signed.notes = append(signed.notes, field.value)
			}
		}
		return nil
	})
	if dialIn {
		// At its observed address and port, whatever endpoint the answer
		// that named it gave (§10.2).
		n.verifyDialledIn(ctx, Contact{c.ID, observed}, connect)
	}
	if errors.Is(err, protocol.ErrBodyBudget) {
		return nil, false, nil, err, 0
	}
	if errors.As(err, &remote) {
		return nil, false, nil, remote, 0
	}
	if err != nil {
		return nil, false, nil, nil, 0
	}
	raw = len(reply.Files) + len(reply.Notes) + len(reply.Sources)
	target := ID(r.Target)
	from := RoutingID(c.ID, c.Endpoint.Addr(), n.config.Named)
	var contacts []Contact
	for i, nodes := range [][]byte{reply.Nodes4, reply.Nodes6} {
		candidates, over, err := decodeAnswerContacts(nodes, i == 1, n.config.Named)
		if err != nil {
			return nil, false, nil, nil, 0
		}
		penalty = penalty || over
		if r.Want&(1<<i) == 0 {
			continue
		}
		var limits diversity
		for _, possible := range candidates {
			if !closer(RoutingID(possible.ID, possible.Endpoint.Addr(), n.config.Named), from, target) {
				continue
			}
			if !(n.config.Named && endpoint.Private(possible.Endpoint.Addr())) {
				g := groups(possible.Endpoint.Addr())
				if g.host == groups(c.Endpoint.Addr()).host || !limits.add(g, 2, 4) {
					continue
				}
			}
			contacts = append(contacts, possible)
		}
	}
	if !reply.Responsible {
		reply = &wire.KadAnswer{}
	} else if err := n.checkResults(r, reply, signed); err != nil {
		return nil, false, nil, nil, 0
	}
	hello := session.PeerHello()
	return reply, hello.Caps&1 != 0 && hello.Nat == 1, contacts, nil, raw
}

func (n *Node) checkResults(request *wire.KadRequest, reply *wire.KadAnswer, raw signedEncodings) error {
	if len(reply.Notes) > 100 || len(reply.Files) > 100 || len(reply.Sources) > 100 {
		return errors.New("ed3k kad: invalid result count")
	}
	// Names past the last source are ignored (§10.3), not a fault.
	reply.FileNames = reply.FileNames[:min(len(reply.FileNames), len(reply.Sources))]
	if request.Search == nil {
		return nil
	}
	var sources []*wire.Peer
	var names []string
	for i, source := range reply.Sources {
		if !n.validSource(source) {
			continue
		}
		name := ""
		if i < len(reply.FileNames) && len(reply.FileNames[i]) <= 255 {
			name = reply.FileNames[i]
		}
		sources = append(sources, source)
		names = append(names, name)
	}
	reply.Sources, reply.FileNames = sources, names
	now := time.Now()
	filter := func(records []*wire.Signed, encoded [][]byte, kind wire.Kind) []*wire.Signed {
		out := records[:0]
		for i, record := range records {
			if record == nil || uint64(record.Key) >= uint64(len(reply.Keys)) || len(reply.Keys[record.Key]) != ed25519.PublicKeySize ||
				i >= len(encoded) || CheckSignedWire(encoded[i]) != nil {
				continue
			}
			body, _, err := VerifyRecord(reply.Keys[record.Key], kind, ID(request.Target), uint8(request.Level), record, now, false)
			if err != nil || kind == wire.Kind_KEYWORD && !matchesQuery(request.Search, body.File) {
				continue
			}
			out = append(out, record)
		}
		return out
	}
	reply.Files = filter(reply.Files, raw.files, wire.Kind_KEYWORD)
	reply.Notes = filter(reply.Notes, raw.notes, wire.Kind_NOTE)
	return nil
}

// QueryIndex queries one explicitly configured index. Its results are
// validated like a Kad reply and never confer routing eligibility. Dials obey
// the §11 redial back-off: no redial sooner than 30 s after the connection
// ended or a dial failed; the wait doubles after each failed try (a failed
// dial, or a connection open less than 60 s) up to 10 min, and goes back to
// 30 s after a connection open 60 s (review K3).
//
// The index node's answer is judged by §11 (review K17): Error{DENIED} is a
// failed try; Error{BUSY} keeps the index node in use but holds requests to
// it until retry_after, 60 s without one; a KadAnswer with responsible =
// false is ErrIndexNotResponsible, no failed try. The index node in use
// inside its redial wait after a normal end answers IndexBusyError: it
// stays in use (review K29).
func (n *Node) QueryIndex(ctx context.Context, r *wire.KadRequest, c Contact, connect Connect) (*wire.KadAnswer, error) {
	answer, _, err := n.QueryIndexPage(ctx, r, c, connect)
	return answer, err
}

// QueryIndexPage is QueryIndex that also returns how many records the
// index node sent, before those failing verification or the query were
// dropped: the count a search adds to offset for the next page (§10.3,
// review K30).
func (n *Node) QueryIndexPage(ctx context.Context, r *wire.KadRequest, c Contact, connect Connect) (*wire.KadAnswer, int, error) {
	if r == nil || connect == nil || validateRequest(r) != nil {
		return nil, 0, protocol.ErrMalformed
	}
	x := &n.indexes
	x.mu.Lock()
	now := time.Now()
	if !x.usable(c.ID, now) {
		d := x.dial(c.ID)
		gap, next := d.gap, d.next
		x.mu.Unlock()
		if gap {
			return nil, 0, &IndexBusyError{Until: next}
		}
		return nil, 0, ErrIndexBackoff
	}
	if until := x.dial(c.ID).busy; now.Before(until) {
		x.mu.Unlock()
		return nil, 0, &IndexBusyError{Until: until}
	}
	x.mu.Unlock()
	var failure error
	answer, _, _, err, raw := n.ask(ctx, r, c, func(ctx context.Context, c Contact) (*protocol.Session, func(), error) {
		session, release, err := connect(ctx, c)
		if err == nil && (session == nil || session.PeerHello().Caps&4 == 0) {
			err = protocol.ErrUnsupported
		}
		x.mu.Lock()
		if err == nil {
			x.watch(c.ID, session, time.Now())
		} else if !errors.Is(err, protocol.ErrBodyBudget) && (ctx.Err() == nil || !errors.Is(err, context.Canceled)) {
			x.failed(c.ID, time.Now())
		}
		x.mu.Unlock()
		failure = err
		return session, release, err
	}, false)
	if failure != nil {
		return nil, 0, failure
	}
	// A local refusal says nothing about the health of the index.
	if errors.Is(err, protocol.ErrBodyBudget) {
		return nil, 0, err
	}
	var remote *protocol.RemoteError
	if errors.As(err, &remote) {
		x.mu.Lock()
		defer x.mu.Unlock()
		now := time.Now()
		switch remote.Code {
		case wire.Error_DENIED:
			x.failed(c.ID, now)
			x.retryAfter(c.ID, now.Add(remote.RetryAfter))
		case wire.Error_BUSY:
			d := x.dial(c.ID)
			d.busy = later(d.busy, now.Add(remote.RetryDelay(0)))
		default:
			// It answered: still in use, only held to its retry_after.
			x.retryAfter(c.ID, now.Add(remote.RetryAfter))
			if d := x.dial(c.ID); now.Before(d.next) {
				d.gap = true
			}
		}
		return nil, 0, remote
	}
	if answer == nil {
		// No valid answer on a working connection: as unreachable.
		if ctx.Err() == nil {
			x.mu.Lock()
			x.failed(c.ID, time.Now())
			x.mu.Unlock()
		}
		return nil, 0, errors.New("ed3k: index did not answer")
	}
	if !answer.Responsible {
		return nil, raw, ErrIndexNotResponsible
	}
	return answer, raw, nil
}

// ErrIndexNotResponsible reports a KadAnswer with responsible = false from
// an index node: a kind it does not store, which goes to Kad (§11 Kad duty).
var ErrIndexNotResponsible = errors.New("ed3k: index node does not store this kind")

// IndexBusyError reports an index node that answered Error{BUSY}: it stays
// in use, and the request is repeated from Until on (§11).
type IndexBusyError struct{ Until time.Time }

func (e *IndexBusyError) Error() string {
	return "ed3k: index node busy until " + e.Until.Format(time.RFC3339)
}
