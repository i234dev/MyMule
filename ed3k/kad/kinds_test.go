package kad

import (
	"bytes"
	"context"
	"crypto"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/checkpoint"
	wire "mymule/ed3k/proto"
)

const (
	stored   = wire.StoreResult_STORED
	full     = wire.StoreResult_FULL
	rejected = wire.StoreResult_REJECTED
	older    = wire.StoreResult_OLDER
)

func newKey(t *testing.T) *identity.NodeKey {
	t.Helper()
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func rawSign(t *testing.T, key *identity.NodeKey, parts ...[]byte) []*wire.Signature {
	t.Helper()
	sig, err := key.Signer().Sign(nil, slices.Concat(parts...), crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	return []*wire.Signature{{Alg: 1, Sig: sig}}
}

// signAs signs a record of any kind; covers is the target, or HIDDEN's base.
func signAs(t *testing.T, key *identity.NodeKey, kind wire.Kind, covers ID, record *wire.Record) *wire.Signed {
	t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return &wire.Signed{Body: body, Sigs: rawSign(t, key, signatureInput(kind, covers, body))}
}

// put runs a signed record through the Store path of a node.
func put(n *Node, kind wire.Kind, target ID, pub []byte, forwarded bool, ip string, signed *wire.Signed, now time.Time) wire.StoreResult {
	original, _ := proto.Marshal(signed)
	r := &wire.KadRequest{Target: target[:], Kind: kind}
	return n.storeSigned(r, storeSender{pub: pub, forwarded: forwarded, ip: netip.MustParseAddr(ip), acceptable: true}, signed, original, now)
}

func find(n *Node, kind wire.Kind, target ID, offset uint32, now time.Time) *wire.KadAnswer {
	a := new(wire.KadAnswer)
	n.records.search(recordTarget{target, kind}, &wire.Query{Offset: offset}, a, now)
	return a
}

func in(now time.Time, d time.Duration) uint64 { return uint64(now.Add(d).Unix()) }

type sample struct {
	kind   wire.Kind
	target ID
	store  *wire.Store
	found  func(*wire.KadAnswer) int
}

// samples is one valid Store of every version-1 kind, sent by key.
func samples(t *testing.T, key *identity.NodeKey, now time.Time) []sample {
	pub, id := []byte(key.Public()), key.NodeID()
	root := bytes.Repeat([]byte{7}, 32)
	file := FileTarget([32]byte(root))
	sign := func(kind wire.Kind, target ID, d time.Duration, r *wire.Record) *wire.Signed {
		r.Expires = in(now, d)
		return signAs(t, key, kind, target, r)
	}
	source := func() *wire.Peer { return &wire.Peer{Ep4: []byte{1, 2, 3, 4, 0, 12}} }
	base := hashTarget("ed3k v1 hidden head", pub)
	hidden := hashTarget("ed3k v1 hidden head target", base[:], be64(uint64(now.Unix()/86400)))
	head := hashTarget("ed3k v1 set head", pub, []byte("sid1"))
	part := hashTarget("ed3k v1 parts", root, []byte("sid1"), nil)
	gate := hashTarget("ed3k v1 gate", id[:])
	alias := hashTarget("ed3k v1 alias", []byte{4}, []byte("sha1"), make([]byte, 20))
	name := hashTarget("ed3k v1 name", pub, []byte("blog"))
	claim := hashTarget("ed3k v1 name claim", []byte("alice"))
	proxy := hashTarget("ed3k v1 proxy", []byte("example.com"))
	svc := hashTarget("ed3k v1 service", []byte("jsonrpc/eth@1"), []byte{id[0] % 8})
	word := KeywordTarget("example", 0)
	sets := func(a *wire.KadAnswer) int { return len(a.Sets) }
	sources := func(a *wire.KadAnswer) int { return len(a.Sources) }
	node := append(make([]byte, 16), 127, 0, 0, 1, 0, 9)
	price := uint64(1)
	return []sample{
		{wire.Kind_SOURCE, file, &wire.Store{Source: source()}, sources},
		{wire.Kind_KEYWORD, word, &wire.Store{Files: []*wire.Signed{sign(wire.Kind_KEYWORD, word, day, &wire.Record{File: &wire.FileInfo{Name: "example.txt", Root: root, Size: 1}})}}, func(a *wire.KadAnswer) int { return len(a.Files) }},
		{wire.Kind_NOTE, file, &wire.Store{Note: sign(wire.Kind_NOTE, file, day, &wire.Record{Note: &wire.Note{Rating: 5}})}, func(a *wire.KadAnswer) int { return len(a.Notes) }},
		{wire.Kind_HEAD, head, &wire.Store{Head: sign(wire.Kind_HEAD, head, day, &wire.Record{Head: &wire.Head{Id: []byte("sid1"), Seq: 1, Root: root}})}, sets},
		{wire.Kind_MEMBER, file, &wire.Store{Members: []*wire.Signed{sign(wire.Kind_MEMBER, file, day, &wire.Record{Member: &wire.SetRef{Set: root}})}}, sets},
		{wire.Kind_LIVE, file, &wire.Store{Source: source()}, sources},
		{wire.Kind_SUB, file, &wire.Store{Source: source()}, sources},
		{wire.Kind_HIDDEN, hidden, &wire.Store{Signer: pub, Head: sign(wire.Kind_HIDDEN, base, day, &wire.Record{Sealed: &wire.Sealed{Seq: 1, Data: make([]byte, 56)}})}, sets},
		{wire.Kind_PART, part, &wire.Store{Head: sign(wire.Kind_PART, part, day, &wire.Record{Part: &wire.Part{SetKey: root, Id: []byte("sid1"), Root: root}})}, sets},
		{wire.Kind_FRIEND, file, &wire.Store{Sealed: make([]byte, 384)}, func(a *wire.KadAnswer) int { return len(a.Friends) }},
		{wire.Kind_ANON, file, &wire.Store{Signer: pub, Anon: sign(wire.Kind_ANON, file, time.Hour, &wire.Record{})}, func(a *wire.KadAnswer) int { return len(a.Anon) / 16 }},
		{wire.Kind_GATE, gate, &wire.Store{Signer: pub, Anon: sign(wire.Kind_GATE, gate, time.Hour, &wire.Record{Gates: &wire.Gates{Issued: in(now, 0), Gates: []*wire.Gate{{Node: node, Gate: make([]byte, 8)}}}})}, func(a *wire.KadAnswer) int { return one(a.Gate != nil) }},
		{wire.Kind_ALIAS, alias, &wire.Store{Aliases: []*wire.Signed{sign(wire.Kind_ALIAS, alias, day, &wire.Record{Alias: &wire.Alias{Scheme: "sha1", Id: make([]byte, 20), Root: root}})}}, func(a *wire.KadAnswer) int { return len(a.Aliases) }},
		{wire.Kind_NAME, name, &wire.Store{Names: []*wire.Signed{sign(wire.Kind_NAME, name, day, &wire.Record{Name: &wire.Name{Zone: pub, Label: "blog", Links: []string{"ed3k:set?x"}}})}}, func(a *wire.KadAnswer) int { return len(a.Names) }},
		{wire.Kind_CLAIM, claim, &wire.Store{Names: []*wire.Signed{sign(wire.Kind_CLAIM, claim, day, &wire.Record{Claim: &wire.Claim{Name: "alice", Zone: root}})}}, func(a *wire.KadAnswer) int { return len(a.Names) }},
		{wire.Kind_MAIL, file, &wire.Store{Mail: [][]byte{make([]byte, 1024)}}, func(a *wire.KadAnswer) int { return len(a.Mail) }},
		{wire.Kind_PROXY, proxy, &wire.Store{Source: source(), Proxy: sign(wire.Kind_PROXY, proxy, time.Hour, &wire.Record{Proxy: &wire.ProxyAd{Host: "example.com"}})}, func(a *wire.KadAnswer) int { return min(len(a.Sources), len(a.Proxies)) }},
		{wire.Kind_SVC, svc, &wire.Store{Source: source(), Service: sign(wire.Kind_SVC, svc, time.Hour, &wire.Record{Service: &wire.ServiceAd{Svc: "jsonrpc/eth@1", Unit: 1, Price: &price, Pay: 1}})}, func(a *wire.KadAnswer) int { return min(len(a.Sources), len(a.Services)) }},
	}
}

// Review E1, §10.3, §13.1: a ROUTER stores, checks and returns every record
// kind of version 1; an index node answers those it does not store as not
// responsible (§11). The records outlive a restart (§10.3 Restart).
func TestRouterStoresEveryKind(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dialed, node, _ := routerSession(t, ctx, true)
	now := time.Now()
	list := samples(t, node.testClientKey, now)
	if len(list) != int(wire.Kind_SVC) {
		t.Fatal("kinds covered:", len(list))
	}
	request := func(r *wire.KadRequest) *wire.KadAnswer {
		t.Helper()
		a := new(wire.KadAnswer)
		if err := dialed.Request(ctx, r, a, true); err != nil {
			t.Fatal(r.Kind, err)
		}
		return a
	}
	for _, s := range list {
		a := request(&wire.KadRequest{Target: s.target[:], Kind: s.kind, Store: s.store})
		if !a.Responsible || slices.ContainsFunc(a.Results, func(r wire.StoreResult) bool { return r != stored }) {
			t.Fatalf("%v: %v", s.kind, a)
		}
		a = request(&wire.KadRequest{Target: s.target[:], Kind: s.kind, Search: &wire.Query{}})
		if !a.Responsible || s.found(a) != 1 || a.More {
			t.Fatalf("%v search: %v", s.kind, a)
		}
		if signedKind(s.kind) && s.kind != wire.Kind_ANON || adKind(s.kind) {
			if len(a.Keys) != 1 || !bytes.Equal(a.Keys[0], node.testClientKey.Public()) {
				t.Fatalf("%v keys: %x", s.kind, a.Keys)
			}
		}
		if sited(s.kind) && !slices.Equal(a.Sites, []uint32{1}) {
			t.Fatalf("%v sites: %v", s.kind, a.Sites)
		}
		if a = request(&wire.KadRequest{Target: s.target[:], Kind: s.kind, Search: &wire.Query{Offset: 1}}); s.found(a) != 0 {
			t.Fatalf("%v beyond the last record: %v", s.kind, a)
		}
	}
	// A SOURCE search goes on with the anonymous sources (hops.md §4.3).
	target := list[0].target
	if a := request(&wire.KadRequest{Target: target[:], Kind: wire.Kind_SOURCE, Search: &wire.Query{}}); len(a.Sources) != 1 || len(a.Anon) != 16 {
		t.Fatal("SOURCE with ANON:", a)
	}
	if a := request(&wire.KadRequest{Target: target[:], Kind: wire.Kind_SOURCE, Search: &wire.Query{Offset: 1}}); len(a.Sources) != 0 || len(a.Anon) != 16 {
		t.Fatal("SOURCE offset into ANON:", a)
	}

	file := checkpoint.File{Key: newKey(t), Network: "test", Purpose: "kad-index", Path: filepath.Join(t.TempDir(), "store")}
	if err := node.SaveIndex(file, now); err != nil {
		t.Fatal(err)
	}
	again := NewNode(Config{Named: true})
	if err := again.LoadIndex(file, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, s := range list {
		before, after := find(node.Node, s.kind, s.target, 0, now), find(again, s.kind, s.target, 0, now.Add(time.Minute))
		if s.found(after) != 1 || !proto.Equal(before, after) {
			t.Fatalf("%v after a restart: %v, before %v", s.kind, after, before)
		}
	}
	a, b := &node.records, &again.records
	if a.count != b.count || a.siteCount != b.siteCount || a.ledgerCount != b.ledgerCount || len(a.held) != len(b.held) {
		t.Fatal("counters after a restart", a.count, b.count, a.siteCount, b.siteCount, a.ledgerCount, b.ledgerCount)
	}

	index := NewNode(Config{Index: true})
	for _, s := range list {
		core := s.kind == wire.Kind_SOURCE || s.kind == wire.Kind_KEYWORD || s.kind == wire.Kind_NOTE
		if index.stores(&wire.KadRequest{Kind: s.kind, Search: &wire.Query{}}) != core {
			t.Fatal("index node and", s.kind)
		}
	}
	if node.stores(&wire.KadRequest{Kind: wire.Kind_SVC + 1}) {
		t.Fatal("a kind added after version 1 (§10.3)")
	}
}

// §10.3: a Store with no record of its kind is malformed; records of other
// kinds are REJECTED in place, as everything after the 256th.
func TestStoreResultsInFieldOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	dialed, node, _ := routerSession(t, ctx, true)
	list := samples(t, node.testClientKey, time.Now())
	member, alias := list[wire.Kind_MEMBER-1], list[wire.Kind_ALIAS-1]
	if err := dialed.Request(ctx, &wire.KadRequest{Target: member.target[:], Kind: wire.Kind_MEMBER, Store: alias.store}, new(wire.KadAnswer), true); err == nil {
		t.Fatal("a Store without a record of its kind")
	}
	proxy := list[wire.Kind_PROXY-1]
	if err := dialed.Request(ctx, &wire.KadRequest{Target: proxy.target[:], Kind: proxy.kind, Store: &wire.Store{Proxy: proxy.store.Proxy}}, new(wire.KadAnswer), true); err == nil {
		t.Fatal("PROXY without source")
	}
	a := new(wire.KadAnswer)
	mixed := &wire.Store{Members: member.store.Members, Aliases: alias.store.Aliases, Head: list[wire.Kind_HEAD-1].store.Head}
	if err := dialed.Request(ctx, &wire.KadRequest{Target: member.target[:], Kind: wire.Kind_MEMBER, Store: mixed}, a, true); err != nil ||
		!slices.Equal(a.Results, []wire.StoreResult{rejected, stored, rejected}) {
		t.Fatal(a.Results, err)
	}
	many := &wire.Store{Aliases: make([]*wire.Signed, 256), Mail: [][]byte{make([]byte, 1024)}}
	for i := range many.Aliases {
		many.Aliases[i] = &wire.Signed{}
	}
	a = new(wire.KadAnswer)
	if err := dialed.Request(ctx, &wire.KadRequest{Target: member.target[:], Kind: wire.Kind_MAIL, Store: many}, a, true); err != nil ||
		len(a.Results) != 257 || a.Results[256] != rejected {
		t.Fatal(len(a.Results), err)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parseSigned(t *testing.T, s string) *wire.Signed {
	t.Helper()
	signed := new(wire.Signed)
	if err := proto.Unmarshal(unhex(t, s), signed); err != nil {
		t.Fatal(err)
	}
	return signed
}

const (
	sampleKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	secondKey = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
)

// tests/vectors-v1.md: records of the extensions signed by another implementation.
func TestExtensionRecordVectors(t *testing.T) {
	now := time.Unix(1791849600, 0)
	hiddenBody := "08808cbbd6063a3c08011238b81b93758f089f47e99ae423ecda105d0268efe788885c6d2cffd65f54435648df77ac45a168e87e5d641e021cd5e5d322373dfff756c292"
	hiddenSig := "fb249f4f0b79d42d17b83e2700ca1c6bf86a8c50e7a4406575e933520ec68beb164e76ae78fb6448adc00697a01c162796f00e72877c197e88f06aa789f6ff0a"
	for _, v := range []struct {
		kind        wire.Kind
		target, pub string
		signed      *wire.Signed
	}{
		{wire.Kind_NAME, "80e8e94c80bf0dcdfdc391068e11d91c", secondKey, parseSigned(t, "0af9010880dedad60662f0010a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1204626c6f671801224c6564336b3a7365743f6b65793d32356e6a71616d637765666c70766b6c37336a34737a61686869686f63347874336b7463676a6e7061696e67723579686b656e612669643d6d6a7767367a7932760a203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c1080e9b5d606188083d4d70620012a4408011240c3db1fdbcd2ce72c6bf3a9f59ac0b5678b555a2c4114570a4e631b6c0299b6b026151c568af38a1166c852375f4ebb6a161cdea7174a80b8e6b37748cf5bcd0b1a44080112408dd07a5ee5c272a93f5f8050cb3a47aff5394c646d24725e5b97f973d534049268a610126e881012955054671bcabcce2c6badfbe062f435537194a8e587e107")},
		{wire.Kind_CLAIM, "baad53bb0da6b905a555699f20d3e90d", secondKey, parseSigned(t, "0a3108808cbbd6066a290a05616c6963651220d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1a4408011240da7930db483cca619828202501b1865634fbda7b2612ff19e3d4d56b8d9631239c3b3c4693f19b99e4638a185ae0ac6e3251078c448877ad63cd4e41035ee30a")},
		{wire.Kind_PROXY, "5237c9f9b9485e7fe17dbc339f4841fe", sampleKey, parseSigned(t, "0a2808808cbbd60672200a0b6578616d706c652e636f6d10c08db70118808080800420808080802828011a4408011240b9c5229c319c0d3e7c06ce7ebd3c101abe2e850d61e273c53886f8f4f117e7135ad4fe1468aeb5514b88c84e7a5d51017ee134a3663752776aa07f885ae09703")},
		{wire.Kind_SVC, "cc298f6b2818804d98128a444f76785c", sampleKey, parseSigned(t, "0a2708d0f5b6d6067a1f0a0d6a736f6e7270632f6574684031100118d00f200828013008580170a0011a44080112404facede946684786a80d13e6bdc39ffc0403bc543248d1560ce1060db14feb1d06887c40b6c34dcfcf21697d1b336c702bb8e90daa83347d1bb278691266fb0f")},
		{wire.Kind_HIDDEN, "3566278da07fab366afdbc5f4d76265c", sampleKey, &wire.Signed{Body: unhex(t, hiddenBody), Sigs: []*wire.Signature{{Alg: 1, Sig: unhex(t, hiddenSig)}}}},
	} {
		target, pub := ID(unhex(t, v.target)), unhex(t, v.pub)
		if _, _, err := VerifyRecord(pub, v.kind, target, 0, v.signed, now, true); err != nil {
			t.Fatal(v.kind, "vector refused")
		}
		other := target
		other[0]++
		if _, _, err := VerifyRecord(pub, v.kind, other, 0, v.signed, now, true); err == nil {
			t.Fatal(v.kind, "accepted under another target")
		}
		bad := proto.Clone(v.signed).(*wire.Signed)
		bad.Sigs[0].Sig[3] ^= 1
		if _, _, err := VerifyRecord(pub, v.kind, target, 0, bad, now, true); err == nil {
			t.Fatal(v.kind, "accepted with a false signature")
		}
	}
}

// multi-author-set.md §1.1, §1.3: a joint head needs a valid grant, a signer
// of the grant and exactly the required cosigs; it beats any head without
// grant, and a higher grant number any lower one. Grant and cosigs of the vectors.
func TestJointHead(t *testing.T) {
	now := time.Unix(1791849600, 0)
	second, err := identity.NodeKeyFromSeed(unhex(t, "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := identity.NodeKeyFromSeed(unhex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
	if err != nil {
		t.Fatal(err)
	}
	target := ID(unhex(t, "db35cab4ac16050fa47f13fbcc4fe600"))
	joint := func() *wire.Joint {
		return &wire.Joint{
			Head: unhex(t, "0a047369643110011a20a80531673365774930793ff75c00db1c6d63db429100c74f81a8ee4a962312fa20bc03"),
			Grant: &wire.SignedGrant{Key: unhex(t, sampleKey),
				Body: unhex(t, "0a047369643110011a20d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1a203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c2002"),
				Sigs: []*wire.Signature{{Alg: 1, Sig: unhex(t, "97479f5ed38efb3beddd796db271a70578d9ef9dbb4ba7844afec30b4079"+"83f87d8a68dc8cec622e3db2409d9cfb18abd80ae7de66be93db7923c5c2e5548e0c")}}},
			Cosigs: []*wire.CoSig{
				{Signer: 0, Sigs: []*wire.Signature{{Alg: 1, Sig: unhex(t, "ea212f46078aaa85ff739ba5c103c46792fead1d0711d2e161e67525bad3755e70ca121de7b7bcd5b801eb59d9ab6fcaaeb2e7d0fd68bedebfd2d26dbd3b6b01")}}},
				{Signer: 1, Sigs: []*wire.Signature{{Alg: 1, Sig: unhex(t, "320c99101c980817915256b1a4213aff11cfaa1cb02bf8f65af8d3b7c3fe3613ac2787b77d0f947bbcb092bc0f81d006b170a0557c84168a970b9e2ca92f6001")}}},
			},
		}
	}
	n := NewNode(Config{MaxRecords: 1000})
	store := func(key *identity.NodeKey, r *wire.Record) wire.StoreResult {
		return put(n, wire.Kind_HEAD, target, key.Public(), false, "8.8.8.8", signAs(t, key, wire.Kind_HEAD, target, r), now)
	}
	for name, change := range map[string]func(*wire.Joint){
		"one cosig missing":   func(j *wire.Joint) { j.Cosigs = j.Cosigs[:1] },
		"a signer twice":      func(j *wire.Joint) { j.Cosigs[1] = j.Cosigs[0] },
		"signer out of range": func(j *wire.Joint) { j.Cosigs[1].Signer = 2 },
		"false cosig":         func(j *wire.Joint) { j.Cosigs[1].Sigs[0].Sig[0] ^= 1 },
		"false grant":         func(j *wire.Joint) { j.Grant.Sigs[0].Sig[0] ^= 1 },
		"another set's grant": func(j *wire.Joint) { j.Grant.Key = second.Public() },
	} {
		j := joint()
		change(j)
		if r := store(second, &wire.Record{Expires: in(now, day), Joint: j}); r != rejected {
			t.Fatal(name, r)
		}
	}
	if r := store(newKey(t), &wire.Record{Expires: in(now, day), Joint: joint()}); r != rejected {
		t.Fatal("record signed by no key of the grant:", r)
	}
	plain := func(seq uint64) *wire.Record {
		return &wire.Record{Expires: in(now, day), Head: &wire.Head{Id: []byte("sid1"), Seq: seq, Root: make([]byte, 32)}}
	}
	if r := store(owner, plain(99)); r != stored {
		t.Fatal("the owner's own head:", r)
	}
	if r := store(second, &wire.Record{Expires: in(now, day), Joint: joint()}); r != stored {
		t.Fatal("joint head of the vectors:", r)
	}
	if r := store(owner, plain(100)); r != older {
		t.Fatal("a head without grant over a joint one:", r)
	}
}

// file-set.md §5.2, hidden-set.md §3, name.md §3.2, hops.md §4.3: one record
// per target, each kind by its own order.
func TestSingleRecordOrder(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	key := newKey(t)
	pub := []byte(key.Public())
	low, high := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	n := NewNode(Config{MaxRecords: 10000, Named: true})
	step := func(kind wire.Kind, covers, target ID, what string, want wire.StoreResult, r *wire.Record) {
		t.Helper()
		if got := put(n, kind, target, pub, signerRequired(kind), "8.8.8.8", signAs(t, key, kind, covers, r), now); got != want {
			t.Fatalf("%v %s: %v", kind, what, got)
		}
	}
	head := hashTarget("ed3k v1 set head", pub, []byte("x"))
	h := func(seq uint64, root []byte, d time.Duration) *wire.Record {
		return &wire.Record{Expires: in(now, d), Head: &wire.Head{Id: []byte("x"), Seq: seq, Root: root}}
	}
	step(wire.Kind_HEAD, head, head, "first", stored, h(5, high, day))
	step(wire.Kind_HEAD, head, head, "lower seq, later end", older, h(4, low, 2*day))
	step(wire.Kind_HEAD, head, head, "lower root", stored, h(5, low, day/2))
	step(wire.Kind_HEAD, head, head, "higher root", older, h(5, high, 2*day))
	step(wire.Kind_HEAD, head, head, "same again", older, h(5, low, day/2))
	step(wire.Kind_HEAD, head, head, "later end", stored, h(5, low, day))
	step(wire.Kind_HEAD, head, head, "higher seq", stored, h(6, high, time.Hour))
	step(wire.Kind_HEAD, head, head, "over 7 days", rejected, h(7, high, 8*day))

	base := hashTarget("ed3k v1 hidden head", pub)
	today := now.Unix() / 86400
	hidden := func(period int64) ID {
		return hashTarget("ed3k v1 hidden head target", base[:], be64(uint64(period)))
	}
	s := func(seq uint64, fill byte, d time.Duration) *wire.Record {
		return &wire.Record{Expires: in(now, d), Sealed: &wire.Sealed{Seq: seq, Data: bytes.Repeat([]byte{fill}, 20)}}
	}
	step(wire.Kind_HIDDEN, base, hidden(today), "first", stored, s(1, 9, 3*day))
	step(wire.Kind_HIDDEN, base, hidden(today), "later end, both past the day's 48 h", stored, s(1, 9, 5*day))
	step(wire.Kind_HIDDEN, base, hidden(today), "lower data", stored, s(1, 8, 3*day))
	step(wire.Kind_HIDDEN, base, hidden(today), "lower seq", older, s(0, 1, 6*day))
	step(wire.Kind_HIDDEN, base, hidden(today-1), "yesterday's target", stored, s(1, 9, 3*day))
	step(wire.Kind_HIDDEN, base, hidden(today-2), "the day before", rejected, s(1, 9, 3*day))
	step(wire.Kind_HIDDEN, base, hidden(today+2), "in two days", rejected, s(1, 9, 3*day))
	if end := n.records.sets[recordTarget{hidden(today), wire.Kind_HIDDEN}][recordKey{}].expires; !end.Equal(time.Unix((today+2)*86400, 0)) {
		t.Fatal("a hidden head kept past 48 h of its day:", end)
	}

	signing := newKey(t)
	name := hashTarget("ed3k v1 name", pub)
	delegate := func(issued time.Duration, scope uint64) *wire.Delegation {
		d := &wire.Delegation{Key: signing.Public(), Issued: in(now, issued), Expires: in(now, 30*day), Scope: scope}
		d.Sigs = rawSign(t, key, []byte("ed3k v1 delegation"), pub, d.Key, be64(d.Issued), be64(d.Expires), be64(d.Scope))
		return d
	}
	under := func(what string, want wire.StoreResult, d *wire.Delegation, seq uint64) {
		t.Helper()
		r := &wire.Record{Expires: in(now, day), Name: &wire.Name{Zone: pub, Seq: seq, Delegation: d}}
		if got := put(n, wire.Kind_NAME, name, signing.Public(), false, "8.8.8.8", signAs(t, signing, wire.Kind_NAME, name, r), now); got != want {
			t.Fatalf("NAME %s: %v", what, got)
		}
	}
	step(wire.Kind_NAME, name, name, "by the root key", stored, &wire.Record{Expires: in(now, day), Name: &wire.Name{Zone: pub, Seq: 50}})
	under("no NAME bit", rejected, delegate(-time.Hour, 2), 1)
	under("a delegation from the future", rejected, delegate(2*time.Hour, 1), 1)
	forged := delegate(-time.Hour, 1)
	forged.Sigs[0].Sig[0] ^= 1
	under("a forged delegation", rejected, forged, 1)
	under("under a delegation", stored, delegate(-time.Hour, 1), 1)
	step(wire.Kind_NAME, name, name, "root key after a delegation", older, &wire.Record{Expires: in(now, day), Name: &wire.Name{Zone: pub, Seq: 60}})
	under("an older delegation, higher seq", older, delegate(-2*time.Hour, 1), 9)
	under("a newer delegation, lower seq", stored, delegate(-time.Minute, 1), 0)

	id := key.NodeID()
	gate := hashTarget("ed3k v1 gate", id[:])
	g := func(issued time.Duration, count int) *wire.Record {
		r := &wire.Record{Expires: in(now, time.Hour), Gates: &wire.Gates{Issued: in(now, issued)}}
		for range count {
			r.Gates.Gates = append(r.Gates.Gates, &wire.Gate{Node: append(make([]byte, 16), 8, 8, 8, 8, 0, 9), Gate: make([]byte, 8)})
		}
		return r
	}
	step(wire.Kind_GATE, gate, gate, "first", stored, g(0, 1))
	step(wire.Kind_GATE, gate, gate, "issued earlier", older, g(-time.Minute, 1))
	step(wire.Kind_GATE, gate, gate, "no gate", rejected, g(time.Minute, 0))
	step(wire.Kind_GATE, gate, gate, "five gates", rejected, g(time.Minute, 5))
	step(wire.Kind_GATE, gate, gate, "issued 2 h ahead", rejected, g(2*time.Hour, 1))
	if r := put(n, wire.Kind_GATE, gate, pub, false, "8.8.8.8", signAs(t, key, wire.Kind_GATE, gate, g(time.Minute, 1)), now); r != rejected {
		t.Fatal("GATE without signer:", r)
	}
}

// Content rules whose breach is REJECTED (each kind's document).
func TestExtensionContentRejected(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	key := newKey(t)
	n := NewNode(Config{MaxRecords: 10000, Named: true})
	changes := map[wire.Kind][]func(*wire.Record){
		wire.Kind_HEAD:   {func(r *wire.Record) { r.Head.Root = r.Head.Root[:31] }, func(r *wire.Record) { r.Note = &wire.Note{} }},
		wire.Kind_MEMBER: {func(r *wire.Record) { r.Member.Set = nil }, func(r *wire.Record) { r.Member.Name = string(make([]byte, 256)) }, func(r *wire.Record) { r.OnAir = &wire.OnAir{} }},
		wire.Kind_HIDDEN: {func(r *wire.Record) { r.Sealed.Data = make([]byte, 11) }, func(r *wire.Record) { r.Sealed.Data = make([]byte, 257) }},
		wire.Kind_PART: {func(r *wire.Record) { r.Part.Root = nil }, func(r *wire.Record) { r.Part.Id = nil },
			func(r *wire.Record) { r.Part.Cert = &wire.Cert{Issuer: make([]byte, 32)} }},
		wire.Kind_ANON: {func(r *wire.Record) { r.Note = &wire.Note{} }, func(r *wire.Record) { r.Expires = in(now, 7*time.Hour) }},
		wire.Kind_GATE: {func(r *wire.Record) { r.Expires = in(now, 3*time.Hour) }, func(r *wire.Record) { r.Gates.Gates[0].Gate = nil }},
		wire.Kind_ALIAS: {func(r *wire.Record) { r.Alias.Scheme = "SHA1" }, func(r *wire.Record) { r.Alias.Id = nil },
			func(r *wire.Record) { r.Alias.Password = string(make([]byte, 129)) }},
		wire.Kind_NAME:  {func(r *wire.Record) { r.Name.Label = "-a" }, func(r *wire.Record) { r.Name.Links = []string{"http://x"} }, func(r *wire.Record) { r.Name.Links = make([]string, 5) }},
		wire.Kind_CLAIM: {func(r *wire.Record) { r.Claim.Name = "al" }, func(r *wire.Record) { r.Claim.Zone = nil }},
		wire.Kind_PROXY: {func(r *wire.Record) { r.Proxy.Host = "" }, func(r *wire.Record) { r.Expires = in(now, 26*time.Hour) }},
		wire.Kind_SVC: {func(r *wire.Record) { r.Service.Svc = "eth" }, func(r *wire.Record) { r.Service.Unit = 5 }, func(r *wire.Record) { r.Service.Price = nil },
			func(r *wire.Record) { r.Service.Pay = 2 }, func(r *wire.Record) { r.Service.Pay, r.Service.PayUrl = 2, "https://user@example.com/" }},
	}
	base := hashTarget("ed3k v1 hidden head", key.Public())
	for _, s := range samples(t, key, now) {
		for i, change := range changes[s.kind] {
			var signed *wire.Signed
			for _, list := range [][]*wire.Signed{{s.store.Head, s.store.Anon, s.store.Proxy, s.store.Service}, s.store.Members, s.store.Aliases, s.store.Names} {
				for _, x := range list {
					if x != nil {
						signed = x
					}
				}
			}
			record := new(wire.Record)
			if err := proto.Unmarshal(signed.Body, record); err != nil {
				t.Fatal(err)
			}
			covers := s.target
			if s.kind == wire.Kind_HIDDEN {
				covers = base
			}
			if _, _, err := VerifyRecord(key.Public(), s.kind, s.target, 0, signAs(t, key, s.kind, covers, record), now, true); err != nil {
				t.Fatal(s.kind, "unchanged record refused")
			}
			change(record)
			if r := put(n, s.kind, s.target, key.Public(), true, "8.8.8.8", signAs(t, key, s.kind, covers, record), now); r != rejected {
				t.Errorf("%v change %d: %v", s.kind, i, r)
			}
		}
	}
}

// multi-author-set.md §3.4: a PART target names its issuer, whose valid,
// unexpired certificate the author needs.
func TestPartCertificate(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	issuer, author := newKey(t), newKey(t)
	set := make([]byte, 32)
	target := hashTarget("ed3k v1 parts", set, []byte("s"), issuer.Public())
	n := NewNode(Config{MaxRecords: 10000})
	store := func(holder *identity.NodeKey, certEnd, end time.Duration) wire.StoreResult {
		cert := &wire.Cert{Issuer: issuer.Public(), Name: "bob", Expires: in(now, certEnd)}
		cert.Sigs = rawSign(t, issuer, []byte("ed3k v1 part cert"), holder.Public(), be64(cert.Expires), []byte("bob"))
		r := &wire.Record{Expires: in(now, end), Part: &wire.Part{SetKey: set, Id: []byte("s"), Cert: cert, Root: make([]byte, 32)}}
		return put(n, wire.Kind_PART, target, author.Public(), false, "8.8.8.8", signAs(t, author, wire.Kind_PART, target, r), now)
	}
	if r := store(newKey(t), 2*day, day); r != rejected {
		t.Fatal("another key's certificate:", r)
	}
	if r := store(author, day, 2*day); r != rejected {
		t.Fatal("record outliving its certificate:", r)
	}
	if r := store(author, -time.Hour, day); r != rejected {
		t.Fatal("expired certificate:", r)
	}
	if r := store(author, 2*day, day); r != stored {
		t.Fatal(r)
	}
}

// ip-diversity.md §2.4 per target and over all targets: address limits are
// REJECTED before the target's room is judged, which is FULL.
func TestKindLimits(t *testing.T) {
	now := time.Now()
	peer := func(s *recordStore, target recordTarget, i int, ip netip.Addr) wire.StoreResult {
		p := peerStore{until: now.Add(time.Hour)}
		binary.BigEndian.PutUint32(p.id[:], uint32(i)+1)
		p.pub = p.id
		if target.kind == wire.Kind_FRIEND {
			p.sealed = make([]byte, 384)
		} else {
			p.source = &wire.Peer{Id: p.id[:16]}
		}
		if adKind(target.kind) {
			p.ad = &wire.Signed{}
		}
		return s.putPeer(target, p, ip, now)
	}
	host := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{8, 1, 1, byte(i)}) }
	for _, kind := range []wire.Kind{wire.Kind_LIVE, wire.Kind_SUB, wire.Kind_FRIEND, wire.Kind_PROXY, wire.Kind_SVC} {
		rule := ruleOf(kind)
		s := &NewNode(Config{MaxRecords: 100000}).records
		target := recordTarget{ID{1}, kind}
		for i := range rule.site {
			if r := peer(s, target, i, host(i/rule.host)); r != stored {
				t.Fatal(kind, i, r)
			}
			if i == rule.host-1 {
				if r := peer(s, target, 999, host(0)); r != rejected {
					t.Fatal(kind, "over the host limit:", r)
				}
			}
		}
		if r := peer(s, target, 999, host(200)); r != rejected {
			t.Fatal(kind, "over the site limit:", r)
		}
		if rule.held == heldNone {
			continue
		}
		ip := netip.MustParseAddr("9.9.9.9")
		for i := range rule.heldHost {
			if r := peer(s, recordTarget{ID{2, byte(i)}, kind}, i, ip); r != stored {
				t.Fatal(kind, i, r)
			}
		}
		if r := peer(s, recordTarget{ID{3}, kind}, 0, ip); r != rejected {
			t.Fatal(kind, "over the bound over all targets:", r)
		}
	}
	// FRIEND: 32 per target, FULL after, a held one renewed.
	s := &NewNode(Config{MaxRecords: 100000}).records
	target := recordTarget{ID{1}, wire.Kind_FRIEND}
	for i := range 32 {
		if r := peer(s, target, i, siteAddr(i)); r != stored {
			t.Fatal(i, r)
		}
	}
	if r := peer(s, target, 99, siteAddr(99)); r != full {
		t.Fatal("33rd friend record:", r)
	}
	if r := peer(s, target, 3, siteAddr(3)); r != stored {
		t.Fatal("renewal at a full target:", r)
	}
}

// proxy.md §9: at a full target a record of a site holding fewer replaces
// the oldest of the site holding most.
func TestProxyFullTargetIsSiteFair(t *testing.T) {
	now := time.Now()
	s := &NewNode(Config{MaxRecords: 100000}).records
	target := recordTarget{ID{1}, wire.Kind_PROXY}
	store := func(id byte, ip netip.Addr, at, until time.Duration) wire.StoreResult {
		p := peerStore{id: [32]byte{id}, pub: [32]byte{id}, source: &wire.Peer{}, ad: &wire.Signed{}, until: now.Add(until)}
		return s.putPeer(target, p, ip, now.Add(at))
	}
	addr := func(site, host int) netip.Addr {
		return netip.AddrFrom4([4]byte{8, byte(site), 1, byte(host)})
	}
	for i := range 64 {
		if r := store(byte(i+1), addr(i/8, i%8/4), time.Duration(i)*time.Second, 5*time.Hour); r != stored {
			t.Fatal(i, r)
		}
	}
	if r := store(1, addr(0, 0), time.Minute, 4*time.Hour); r != older {
		t.Fatal("an earlier end:", r)
	}
	for i := range 8 {
		if r := store(byte(100+i), addr(20+i, 0), 2*time.Minute, 5*time.Hour); r != stored {
			t.Fatal("a new site at a full target:", r)
		}
	}
	sites := map[netip.Prefix]int{}
	for _, r := range s.sets[target] {
		sites[r.site]++
	}
	for i := range 8 {
		if n := sites[groups(addr(i, 0)).site]; n != 7 {
			t.Fatal("each of the 8 sites gives one record, site", i, "holds", n)
		}
		if _, held := s.sets[target][recordKey{pub: [32]byte{byte(8*i + 1)}}]; held {
			t.Fatal("the oldest record of site", i, "stayed")
		}
	}
	if r := store(200, addr(0, 9), 3*time.Minute, 5*time.Hour); r != full {
		t.Fatal("a site already holding most:", r)
	}
}

// mail.md §4: arrival order, the same bytes once, each record 8 days, and a
// new mail_epoch whenever one goes.
func TestMail(t *testing.T) {
	now := time.Now()
	n := NewNode(Config{MaxRecords: 100000})
	target := recordTarget{ID{1}, wire.Kind_MAIL}
	letter := func(i int) []byte {
		b := make([]byte, 1024)
		binary.BigEndian.PutUint32(b, uint32(i))
		return b
	}
	if a := find(n, target.kind, target.target, 0, now); a.MailEpoch != 0 {
		t.Fatal("epoch of an empty target")
	}
	for i := range 300 {
		if r := n.records.putMail(target, letter(i), siteAddr(i/200), now.Add(time.Duration(i)*time.Hour/300)); r != stored {
			t.Fatal(i, r)
		}
	}
	first := find(n, target.kind, target.target, 0, now)
	if r := n.records.putMail(target, letter(7), siteAddr(9), now); r != stored || n.records.count != 300 {
		t.Fatal("the same bytes again:", r, n.records.count)
	}
	second := find(n, target.kind, target.target, 256, now)
	if len(first.Mail) != 256 || !first.More || len(second.Mail) != 44 || second.More || first.MailEpoch == 0 || first.MailEpoch != second.MailEpoch {
		t.Fatal("pages", len(first.Mail), len(second.Mail))
	}
	for i, b := range append(first.Mail, second.Mail...) {
		if !bytes.Equal(b, letter(i)) {
			t.Fatal("not in arrival order at", i)
		}
	}
	if a := find(n, target.kind, target.target, 0, now.Add(8*day-time.Second)); len(a.Mail) != 256 || a.MailEpoch != first.MailEpoch {
		t.Fatal("mail gone before its 8 days")
	}
	later := n.records.sets[target][recordKey{pub: identity.H("MyMule mail record", letter(0))}].expires
	if a := find(n, target.kind, target.target, 0, later); a.MailEpoch == first.MailEpoch || later.Sub(now) > 8*day+time.Hour {
		t.Fatal("epoch kept after records went")
	}
	// 256 per host.
	other := recordTarget{ID{2}, wire.Kind_MAIL}
	for i := range 257 {
		want := stored
		if i == 256 {
			want = rejected
		}
		if r := n.records.putMail(other, letter(i), siteAddr(50), now); r != want {
			t.Fatal(i, r)
		}
	}
}

// file-set.md §6, alias.md §3: sets by publisher sites counted, displaced
// ones included; signer counts none; a claim tuple is told apart by its password.
func TestSitesOrderSetsAndAliases(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	n := NewNode(Config{MaxRecords: 100000})
	target := recordTarget{ID{1}, wire.Kind_MEMBER}
	member := func(set byte, end time.Duration) *wire.Record {
		return &wire.Record{Expires: in(now, end), Member: &wire.SetRef{Set: bytes.Repeat([]byte{set}, 32)}}
	}
	store := func(pub int, set byte, end time.Duration, forwarded bool) wire.StoreResult {
		return n.records.putSigned(target, [32]byte{byte(pub)}, siteAddr(pub), &wire.Signed{}, member(set, end), 0, forwarded, now)
	}
	for i := range 6 {
		if r := store(i+1, 1, day, false); r != stored {
			t.Fatal(i, r)
		}
	}
	for i := range 3 {
		store(i+10, 2, 2*day, false)
		store(i+20, 3, day, true)
	}
	a := find(n, target.kind, target.target, 0, now)
	if !slices.Equal(a.Sites, []uint32{6, 3, 0}) || len(a.Sets) != 3 || len(n.records.roots[target][[32]byte(bytes.Repeat([]byte{1}, 32))]) != keepPerFile {
		t.Fatal("sites", a.Sites, len(a.Sets))
	}
	// The set's own publisher stores directly what a follower stored first.
	if r := store(20, 3, day, false); r != stored {
		t.Fatal("direct Store of a record held through signer:", r)
	}
	if a = find(n, target.kind, target.target, 0, now); !slices.Equal(a.Sites, []uint32{6, 3, 1}) {
		t.Fatal("sites after corroboration", a.Sites)
	}
	if a = find(n, target.kind, target.target, 0, now.Add(day)); !slices.Equal(a.Sites, []uint32{3}) {
		t.Fatal("sites past their records' end", a.Sites)
	}
	// 4 sets per publisher key, REJECTED before the target.
	for i := range 5 {
		want := stored
		if i == 4 {
			want = rejected
		}
		if r := store(40, byte(50+i), day, false); r != want {
			t.Fatal("set", i, r)
		}
	}
	alias := recordTarget{ID{2}, wire.Kind_ALIAS}
	for i, password := range []string{"", "x"} {
		r := &wire.Record{Expires: in(now, day), Alias: &wire.Alias{Root: make([]byte, 32), Password: password}}
		if got := n.records.putSigned(alias, [32]byte{byte(i + 1)}, siteAddr(i+1), &wire.Signed{}, r, 0, false, now); got != stored {
			t.Fatal(got)
		}
	}
	if a = find(n, alias.kind, alias.target, 0, now); len(a.Aliases) != 2 || !slices.Equal(a.Sites, []uint32{1, 1}) {
		t.Fatal("claim tuples", len(a.Aliases), a.Sites)
	}
}

// name.md §4.2: at a full CLAIM target a zone of at most one site gives way,
// else a zone gets in once more sites named it than the weakest held one,
// its refusals counted; signer never displaces.
func TestClaimFullTarget(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	n := NewNode(Config{MaxRecords: 100000})
	target := recordTarget{ID{1}, wire.Kind_CLAIM}
	zone := func(z int) [32]byte { return [32]byte{byte(z), byte(z >> 8), 1} }
	pubs := 0
	store := func(z, site int, forwarded bool, at time.Duration) wire.StoreResult {
		pubs++
		root := zone(z)
		r := &wire.Record{Expires: in(now, 5*day), Claim: &wire.Claim{Zone: root[:]}}
		ip := netip.AddrFrom4([4]byte{byte(20 + site>>8), byte(site), 1, 1})
		return n.records.putSigned(target, [32]byte{byte(pubs), byte(pubs >> 8)}, ip, &wire.Signed{}, r, 0, forwarded, now.Add(at))
	}
	site := 0
	// 64 zones of 2 sites each; zone 0 only 1.
	for z := range 64 {
		for k := range 2 {
			if z == 0 && k == 1 {
				continue
			}
			site++
			if r := store(z, site, false, time.Duration(z)*time.Second); r != stored {
				t.Fatal(z, r)
			}
		}
	}
	held := func(z int) bool { return n.records.roots[target][zone(z)] != nil }
	if r := store(100, 900, true, time.Hour); r != rejected || !held(0) {
		t.Fatal("signer displacing a zone:", r)
	}
	if r := store(100, 901, false, time.Hour); r != stored || held(0) || !held(100) {
		t.Fatal("a one-site zone did not give way:", r)
	}
	// Zone 100 has one site; it yields to zone 101, which gets a second.
	store(101, 902, false, time.Hour)
	store(101, 903, false, time.Hour)
	if !held(101) || held(100) {
		t.Fatal("zone 101 not held")
	}
	// Every zone has 2 sites now: 1 and 2 sites are refused, 3 get in.
	for i, want := range []wire.StoreResult{full, full, stored} {
		if r := store(102, 910+i, false, 2*time.Hour); r != want {
			t.Fatal("site", i+1, "of a new zone:", r)
		}
	}
	if r := store(103, 920, true, 2*time.Hour); r != full {
		t.Fatal("signer at a target where no zone gives way:", r)
	}
	if len(n.records.roots[target]) != 64 || n.records.sites[target][zone(102)].count(now) != 3 {
		t.Fatal("zones", len(n.records.roots[target]), "sites", n.records.sites[target][zone(102)].count(now))
	}
	if len(n.records.refused[target]) == 0 {
		t.Fatal("the displaced zone is not remembered")
	}
	for i := range 200 {
		store(1000+i, 2000+i, false, 3*time.Hour)
	}
	if got := len(n.records.refused[target]); got != maxRefused {
		t.Fatal("refused zones", got)
	}
	count := 0
	for _, sets := range n.records.sites[target] {
		count += len(sets)
	}
	for _, z := range n.records.refused[target] {
		count += len(z.sites)
	}
	if count != n.records.siteCount {
		t.Fatal("sites counted", n.records.siteCount, "held", count)
	}
	n.records.mu.Lock()
	n.records.expire(now.Add(30 * day))
	n.records.pruneLedgers(now.Add(30 * day))
	n.records.pruneSites(now.Add(30 * day))
	n.records.mu.Unlock()
	if s := &n.records; s.count+s.siteCount+s.ledgerCount+len(s.usage)+len(s.sites)+len(s.refused)+len(s.roots) != 0 {
		t.Fatal("left after everything ended:", s.count, s.siteCount, s.ledgerCount, len(s.usage), len(s.sites), len(s.refused))
	}
}

// Review K45, §10.3: http and links live with the source record and come
// back in sources order; a Store with also leaves what it does not carry,
// one without replaces the record whole. Over 3, or a URL over 256 B, the
// record is REJECTED (http-source.md §2.2, hoster.md §2).
func TestSourceLinks(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	dialed, node, _ := routerSession(t, ctx, true)
	target, other := ID{1}, ID{2}
	store := func(s *wire.Store) []wire.StoreResult {
		t.Helper()
		s.Source = &wire.Peer{}
		a := new(wire.KadAnswer)
		if err := dialed.Request(ctx, &wire.KadRequest{Target: target[:], Kind: wire.Kind_SOURCE, Store: s}, a, true); err != nil {
			t.Fatal(err)
		}
		return a.Results
	}
	held := func(tg ID) *wire.KadAnswer { return find(node.Node, wire.Kind_SOURCE, tg, 0, time.Now()) }
	link := func(url string) []*wire.HttpSource { return []*wire.HttpSource{{Url: url}} }
	store(&wire.Store{Http: link("https://a/x"), Links: link("https://b/y"), FileNames: []string{"name"}})
	if a := held(target); len(a.Http) != 1 || a.Http[0].Url != "https://a/x" || len(a.Links) != 1 || a.Links[0].Url != "https://b/y" || a.FileNames[0] != "name" {
		t.Fatal(a)
	}
	store(&wire.Store{Also: other[:], FileNames: []string{"", "second"}})
	if a := held(target); len(a.Http) != 1 || len(a.Links) != 1 || a.FileNames[0] != "name" {
		t.Fatal("a batch cleared what it did not carry:", a)
	}
	if a := held(other); len(a.Http) != 0 || a.FileNames[0] != "second" {
		t.Fatal(a)
	}
	for _, bad := range []*wire.Store{
		{Http: slices.Repeat(link("https://a"), 4)},
		{Links: link("https://" + string(bytes.Repeat([]byte{'a'}, 256)))},
		{Http: []*wire.HttpSource{{Sealed: &wire.SealedChunk{Key: make([]byte, 33)}}}},
	} {
		if r := store(bad); len(r) != 1 || r[0] != rejected {
			t.Fatal("over a limit:", r)
		}
	}
	if a := held(target); len(a.Http) != 1 {
		t.Fatal("a refused Store changed the record:", a)
	}
	store(&wire.Store{})
	if a := held(target); len(a.Http)+len(a.Links) != 0 || a.FileNames[0] != "" || node.records.linkUnits != 0 {
		t.Fatal("a Store without also did not replace the record whole:", a, node.records.linkUnits)
	}
}

// At most 16 http per answer, in sources order; their bytes are bounded per
// host beside the record count.
func TestLinksBounded(t *testing.T) {
	now := time.Now()
	n := NewNode(Config{MaxRecords: 1600})
	put := func(i int, ip netip.Addr) wire.StoreResult {
		p := peerStore{id: [32]byte{byte(i), byte(i >> 8), 1}, source: &wire.Peer{}, http: slices.Repeat([]*wire.HttpSource{{Url: string(bytes.Repeat([]byte{'u'}, 250))}}, 3)}
		return n.records.putPeer(recordTarget{ID{byte(i / 200)}, wire.Kind_SOURCE}, p, ip, now)
	}
	for i := range 10 {
		if r := put(i, siteAddr(i)); r != stored {
			t.Fatal(i, r)
		}
	}
	if a := find(n, wire.Kind_SOURCE, ID{}, 0, now); len(a.Sources) != 10 || len(a.Http) != 16 {
		t.Fatal(len(a.Sources), len(a.Http))
	}
	declined := 0
	for i := range 400 {
		ip := netip.AddrFrom16([16]byte{0x2a, 1, 0, 0, 0, 0, 0, byte(i / 8)})
		if put(1000+i*200, ip) == wire.StoreResult_DECLINED {
			declined++
		}
	}
	if declined == 0 || n.records.linkUnits > n.records.capacity/2 {
		t.Fatal("link bytes unbounded:", declined, n.records.linkUnits)
	}
}
