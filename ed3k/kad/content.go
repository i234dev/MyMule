package kad

import (
	"cmp"
	"crypto/ed25519"
	"encoding/binary"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"mymule/ed3k/identity"
	wire "mymule/ed3k/proto"
)

// Storing-node checks of the signed kinds the extensions define (review
// E1). Everything here is cheap; signatures inside a record (grants, cosigs,
// certificates, delegations) are returned as sigChecks, verified only after
// every other check and limit.

// A sigCheck is a signature list that must be valid under pub over msg.
type sigCheck struct {
	pub, msg []byte
	sigs     []*wire.Signature
}

func (c sigCheck) ok() bool {
	ed, ok := ed25519Of(c.sigs)
	return ok && identity.VerifyStrict(c.pub, c.msg, ed) == nil
}

// ed25519Of returns the required Ed25519 signature of a list: at most one per
// algorithm, none with alg 0, unknown algorithms ignored (§10.7).
func ed25519Of(sigs []*wire.Signature) ([]byte, bool) {
	var ed []byte
	seen := make(map[uint32]bool, len(sigs))
	for _, sig := range sigs {
		if sig == nil || sig.Alg == 0 || seen[sig.Alg] {
			return nil, false
		}
		seen[sig.Alg] = true
		if sig.Alg == 1 {
			ed = sig.Sig
		}
	}
	return ed, seen[1]
}

// recordOrder is the order of the kinds with one of their own: the higher
// rank, then the higher seq, then the lower low wins (file-set.md §5.2,
// hidden-set.md §3, multi-author-set.md §1.3 and §3.4, hops.md §4.3, name.md §3.2).
// Of equal ones the later signed expires wins, which the time the record is
// held until may cut short (HIDDEN).
type recordOrder struct {
	rank, seq uint64
	low       string
	expires   uint64
}

// content is what the checks of a record found out about it.
type content struct {
	// covers is what the record signature covers in place of the target
	// (HIDDEN: the day-independent base).
	covers ID
	// until is when the storing node deletes the record.
	until  time.Time
	checks []sigCheck
}

// onlyField reports that field number is set and no other field of the
// record but expires; unknown fields are ignored (§16). 0: expires alone.
func onlyField(record *wire.Record, number protowire.Number) bool {
	found, others := number == 0, false
	record.ProtoReflect().Range(func(field protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		switch field.Number() {
		case 1:
		case number:
			found = true
		default:
			others = true
		}
		return true
	})
	return found && !others
}

func hashTarget(ctx string, parts ...[]byte) ID {
	h := identity.H(ctx, parts...)
	return ID(h[:16])
}

func be64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// atMostAhead reports t no more than span after now, for untrusted seconds.
func atMostAhead(t uint64, now time.Time, span time.Duration) bool {
	return t <= uint64(now.Add(span).Unix())
}

// checkContent applies a kind's content, target and size checks to a record
// signed by pub. KEYWORD and NOTE are recordContent's.
func checkContent(pub ed25519.PublicKey, kind wire.Kind, target ID, level uint8, record *wire.Record, named bool, now time.Time) (content, bool) {
	c := content{covers: target, until: time.Unix(int64(min(record.Expires, math.MaxInt64)), 0)}
	ok := false
	switch kind {
	case wire.Kind_KEYWORD, wire.Kind_NOTE:
		ok = recordContent(kind, target, level, record)
	case wire.Kind_HEAD:
		if record.Joint != nil {
			ok = onlyField(record, 8) && c.jointHead(pub, target, record.Joint)
		} else {
			ok = onlyField(record, 4) && validHead(record.Head) &&
				hashTarget("ed3k v1 set head", pub, record.Head.Id) == target
		}
	case wire.Kind_MEMBER:
		ok = onlyField(record, 5) && len(record.Member.Set) == 32 && len(record.Member.Name) <= 255
	case wire.Kind_HIDDEN:
		ok = onlyField(record, 7) && c.hiddenHead(pub, target, record.Sealed, now)
	case wire.Kind_PART:
		ok = onlyField(record, 9) && c.part(pub, target, record, now)
	case wire.Kind_ANON:
		ok = onlyField(record, 0)
	case wire.Kind_GATE:
		ok = onlyField(record, 10) && validGates(pub, target, record.Gates, named, now)
	case wire.Kind_ALIAS:
		ok = onlyField(record, 11) && validAlias(target, record.Alias)
	case wire.Kind_NAME:
		ok = onlyField(record, 12) && c.name(pub, target, record, now)
	case wire.Kind_CLAIM:
		ok = onlyField(record, 13) && globalLabel(record.Claim.Name) && len(record.Claim.Zone) == 32 &&
			hashTarget("ed3k v1 name claim", []byte(record.Claim.Name)) == target
	case wire.Kind_PROXY:
		ok = onlyField(record, 14) && len(record.Proxy.Host) >= 1 && len(record.Proxy.Host) <= 253 &&
			hashTarget("ed3k v1 proxy", []byte(record.Proxy.Host)) == target
	case wire.Kind_SVC:
		ok = onlyField(record, 15) && validService(pub, target, record.Service)
	}
	return c, ok
}

func validHead(h *wire.Head) bool {
	return len(h.Id) >= 1 && len(h.Id) <= 32 && len(h.Root) == 32 && len(h.Name) <= 255
}

// openGrant parses a grant and checks everything but its signature
// (multi-author-set.md §1.1).
func openGrant(s *wire.SignedGrant) (*wire.Grant, bool) {
	if s == nil || len(s.Key) != 32 {
		return nil, false
	}
	g := new(wire.Grant)
	if proto.Unmarshal(s.Body, g) != nil || g.Number < 1 || len(g.Id) < 1 || len(g.Id) > 32 ||
		len(g.Keys) < 1 || len(g.Keys) > 8 || g.Required < 1 || g.Required > uint32(min(4, len(g.Keys))) {
		return nil, false
	}
	seen := make(map[string]bool)
	for _, key := range g.Keys {
		if len(key) != 32 || seen[string(key)] {
			return nil, false
		}
		seen[string(key)] = true
	}
	return g, true
}

// openJoint returns the grant and head of a joint head.
func openJoint(j *wire.Joint) (*wire.Grant, *wire.Head, bool) {
	grant, ok := openGrant(j.Grant)
	head := new(wire.Head)
	if !ok || proto.Unmarshal(j.Head, head) != nil {
		return nil, nil, false
	}
	return grant, head, true
}

// jointHead checks a head several keys signed (multi-author-set.md §1.3):
// exactly the required cosigs, so the checks are bounded.
func (c *content) jointHead(pub ed25519.PublicKey, target ID, j *wire.Joint) bool {
	grant, head, ok := openJoint(j)
	if !ok || !validHead(head) || len(grant.Id) > 16 || head.Name != "" || string(head.Id) != string(grant.Id) ||
		hashTarget("ed3k v1 set head", j.Grant.Key, grant.Id) != target ||
		!slices.ContainsFunc(grant.Keys, func(key []byte) bool { return string(key) == string(pub) }) ||
		len(j.Cosigs) != int(grant.Required) {
		return false
	}
	c.checks = append(c.checks, sigCheck{j.Grant.Key, append([]byte("ed3k v1 set grant"), j.Grant.Body...), j.Grant.Sigs})
	msg := slices.Concat([]byte("ed3k v1 joint head"), target[:], be64(grant.Number), j.Head)
	seen := make(map[uint32]bool)
	for _, cosig := range j.Cosigs {
		if cosig == nil || cosig.Signer >= uint32(len(grant.Keys)) || seen[cosig.Signer] {
			return false
		}
		seen[cosig.Signer] = true
		c.checks = append(c.checks, sigCheck{grant.Keys[cosig.Signer], msg, cosig.Sigs})
	}
	return true
}

// hiddenHead checks a hidden set's head (hidden-set.md §2, §3): the target is
// the signing key's for the day before, today or the day after, the
// signature covers its base, and the record goes 48 h after the target's
// day began at the latest.
func (c *content) hiddenHead(pub ed25519.PublicKey, target ID, s *wire.Sealed, now time.Time) bool {
	if len(s.Data) < 12 || len(s.Data) > 256 {
		return false
	}
	base := hashTarget("ed3k v1 hidden head", pub)
	today := now.Unix() / 86400
	for period := today - 1; period <= today+1; period++ {
		if hashTarget("ed3k v1 hidden head target", base[:], be64(uint64(period))) != target {
			continue
		}
		if end := time.Unix(period*86400, 0).Add(2 * day); end.Before(c.until) {
			c.until = end
		}
		c.covers = base
		return c.until.After(now)
	}
	return false
}

// part checks a set part's head (multi-author-set.md §3.4).
func (c *content) part(pub ed25519.PublicKey, target ID, record *wire.Record, now time.Time) bool {
	p := record.Part
	if len(p.SetKey) != 32 || len(p.Id) < 1 || len(p.Id) > 32 || len(p.Root) != 32 {
		return false
	}
	var issuer []byte
	if cert := p.Cert; cert != nil {
		if len(cert.Issuer) != 32 || len(cert.Name) > 64 ||
			cert.Expires != 0 && (cert.Expires <= uint64(now.Unix()) || record.Expires > cert.Expires) {
			return false
		}
		issuer = cert.Issuer
		c.checks = append(c.checks, sigCheck{issuer,
			slices.Concat([]byte("ed3k v1 part cert"), pub, be64(cert.Expires), []byte(cert.Name)), cert.Sigs})
	}
	return hashTarget("ed3k v1 parts", p.SetKey, p.Id, issuer) == target
}

// validGates checks where an anonymous node is reached (hops.md §4.3).
func validGates(pub ed25519.PublicKey, target ID, g *wire.Gates, named bool, now time.Time) bool {
	id, err := identity.NodeID(pub)
	if err != nil || hashTarget("ed3k v1 gate", id[:]) != target ||
		len(g.Gates) < 1 || len(g.Gates) > 4 || !atMostAhead(g.Issued, now, time.Hour) {
		return false
	}
	for _, gate := range g.Gates {
		if gate == nil || len(gate.Gate) != 8 || len(gate.Node) != 22 && len(gate.Node) != 34 {
			return false
		}
		if node, err := DecodeContacts(gate.Node, len(gate.Node) == 34, named); err != nil || len(node) != 1 {
			return false
		}
	}
	return true
}

func validAlias(target ID, a *wire.Alias) bool {
	if len(a.Scheme) < 1 || len(a.Scheme) > 16 || !onlyBytes(a.Scheme, "-") || len(a.Id) < 1 || len(a.Id) > 64 ||
		len(a.Root) != 32 || len(a.Name) > 255 || len(a.Entry) > 255 || len(a.Password) > 128 {
		return false
	}
	return hashTarget("ed3k v1 alias", []byte{byte(len(a.Scheme))}, []byte(a.Scheme), a.Id) == target
}

// aliasTuple is the claim an alias makes, (root, rel, entry, password), told
// apart whatever bytes entry and password hold (alias.md §3).
func aliasTuple(a *wire.Alias) [32]byte {
	return identity.H("MyMule alias claim tuple", a.Root, be64(uint64(a.Rel)), be64(uint64(len(a.Entry))), []byte(a.Entry), []byte(a.Password))
}

// onlyBytes reports a text of a–z, 0–9 and the bytes of extra.
func onlyBytes(text, extra string) bool {
	for i := range len(text) {
		if b := text[i]; (b < 'a' || b > 'z') && (b < '0' || b > '9') && strings.IndexByte(extra, b) < 0 {
			return false
		}
	}
	return true
}

func validLabel(label string) bool {
	return len(label) >= 1 && len(label) <= 63 && onlyBytes(label, "-") &&
		label[0] != '-' && label[len(label)-1] != '-' && !strings.HasPrefix(label, "xn--")
}

func globalLabel(label string) bool { return len(label) >= 3 && validLabel(label) }

// zoneName reports a name of name.md §1.1, or the empty apex.
func zoneName(name string) bool {
	if name == "" {
		return true
	}
	labels := strings.Split(name, ".")
	return len(name) <= 253 && len(labels) <= 8 && !slices.ContainsFunc(labels, func(l string) bool { return !validLabel(l) })
}

// name checks a zone's name record (name.md §2, §3.2).
func (c *content) name(pub ed25519.PublicKey, target ID, record *wire.Record, now time.Time) bool {
	n := record.Name
	if len(n.Zone) != 32 || !zoneName(n.Label) || len(n.Links) > 4 || len(n.Sub) != 0 && len(n.Sub) != 32 ||
		hashTarget("ed3k v1 name", n.Zone, []byte(n.Label)) != target {
		return false
	}
	total := 0
	for _, link := range n.Links {
		if total += len(link); len(link) < 6 || !strings.HasPrefix(link, "ed3k:") {
			return false
		}
	}
	if total > 512 {
		return false
	}
	d := n.Delegation
	if d == nil {
		return string(n.Zone) == string(pub)
	}
	const longest = 90 * 86400
	if len(d.Key) != 32 || string(d.Key) != string(pub) || string(d.Key) == string(n.Zone) || d.Scope&1 == 0 ||
		!atMostAhead(d.Issued, now, time.Hour) || d.Expires <= d.Issued || d.Expires-d.Issued > longest ||
		d.Expires <= uint64(now.Unix()) || record.Expires > d.Expires {
		return false
	}
	c.checks = append(c.checks, sigCheck{n.Zone,
		slices.Concat([]byte("ed3k v1 delegation"), n.Zone, d.Key, be64(d.Issued), be64(d.Expires), be64(d.Scope)), d.Sigs})
	return true
}

// serviceName checks family "/" name [ "@" variant ] (service.md §1).
func serviceName(svc string) bool {
	family, rest, found := strings.Cut(svc, "/")
	name, variant, varied := strings.Cut(rest, "@")
	return found && len(svc) >= 3 && len(svc) <= 64 && family != "" && name != "" && (!varied || variant != "") &&
		onlyBytes(family, ".-") && onlyBytes(name, ".-") && onlyBytes(variant, ".-")
}

func validService(pub ed25519.PublicKey, target ID, s *wire.ServiceAd) bool {
	id, err := identity.NodeID(pub)
	if err != nil || !serviceName(s.Svc) || hashTarget("ed3k v1 service", []byte(s.Svc), []byte{id[0] % 8}) != target ||
		s.Unit < 1 || s.Unit > 4 || s.Pay&1 != 0 && s.Price == nil || s.Pay&2 != 0 && s.PayUrl == "" ||
		len(s.Info)+len(s.Offer) > 384 || len(s.PayUrl) > 256 {
		return false
	}
	if s.PayUrl == "" {
		return true
	}
	u, err := url.Parse(s.PayUrl)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.Contains(s.PayUrl, "#")
}

// ownOrder reports the kinds whose records are not ordered by expires alone.
func ownOrder(kind wire.Kind) bool {
	switch kind {
	case wire.Kind_HEAD, wire.Kind_HIDDEN, wire.Kind_PART, wire.Kind_GATE, wire.Kind_NAME:
		return true
	}
	return false
}

// orderOf returns the place of a checked record in its kind's own order.
func orderOf(kind wire.Kind, record *wire.Record, body []byte) recordOrder {
	switch kind {
	case wire.Kind_HEAD:
		if record.Joint != nil {
			if grant, head, ok := openJoint(record.Joint); ok {
				return recordOrder{grant.Number, head.Seq, string(head.Root), record.Expires}
			}
		} else if record.Head != nil {
			return recordOrder{0, record.Head.Seq, string(record.Head.Root), record.Expires}
		}
	case wire.Kind_HIDDEN:
		return recordOrder{0, record.Sealed.GetSeq(), string(record.Sealed.GetData()), record.Expires}
	case wire.Kind_PART:
		return recordOrder{0, record.Part.GetSeq(), string(record.Part.GetRoot()), record.Expires}
	case wire.Kind_GATE:
		return recordOrder{0, record.Gates.GetIssued(), string(body), record.Expires}
	case wire.Kind_NAME:
		// Canonical bytes of the Name: known fields only, in field order (§0).
		name := proto.Clone(record.Name).(*wire.Name)
		name.ProtoReflect().SetUnknown(nil)
		if d := name.GetDelegation(); d != nil {
			d.ProtoReflect().SetUnknown(nil)
			for _, sig := range d.Sigs {
				sig.ProtoReflect().SetUnknown(nil)
			}
		}
		canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(name)
		if err != nil {
			return recordOrder{}
		}
		return recordOrder{record.Name.GetDelegation().GetIssued(), record.Name.GetSeq(), string(canonical), record.Expires}
	}
	return recordOrder{}
}

// compare is above 0 when a is the newer of two.
func (a recordOrder) compare(b recordOrder) int {
	if c := cmp.Compare(a.rank, b.rank); c != 0 {
		return c
	}
	if c := cmp.Compare(a.seq, b.seq); c != 0 {
		return c
	}
	if c := strings.Compare(b.low, a.low); c != 0 {
		return c
	}
	return cmp.Compare(a.expires, b.expires)
}

// entryRoot names what a signed record is about within its target: the
// file, set, claim tuple or zone of a placed kind, nothing for the others.
func entryRoot(kind wire.Kind, record *wire.Record) (root [32]byte, ok bool) {
	var raw []byte
	switch kind {
	case wire.Kind_KEYWORD:
		raw = record.GetFile().GetRoot()
	case wire.Kind_MEMBER:
		raw = record.GetMember().GetSet()
	case wire.Kind_CLAIM:
		raw = record.GetClaim().GetZone()
	case wire.Kind_ALIAS:
		if record.Alias == nil {
			return root, false
		}
		return aliasTuple(record.Alias), true
	default:
		return root, true
	}
	if len(raw) != 32 {
		return root, false
	}
	return [32]byte(raw), true
}

// signedKey is the key a signed record is held under: its publisher and
// entry, or nothing but the target for a kind with one record per target.
func signedKey(kind wire.Kind, pub [32]byte, record *wire.Record) (recordKey, bool) {
	if ruleOf(kind).shape == shapeSingle {
		return recordKey{}, true
	}
	root, ok := entryRoot(kind, record)
	return recordKey{pub: pub, root: root}, ok
}
