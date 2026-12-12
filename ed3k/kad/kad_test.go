package kad

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/text/unicode/norm"

	"mymule/ed3k/identity"
	"mymule/ed3k/internal/endpoint"
	wire "mymule/ed3k/proto"
	"mymule/ed3k/protocol"
	"mymule/ed3k/transport"
)

func TestRoutingVectors(t *testing.T) {
	id := ID(decodeHex(t, "cf617f4479e97358c9d31741900a90ae"))
	for _, test := range []struct {
		address string
		want    string
		low     byte
	}{
		{"124.31.75.21", "719c3f4479e97358c9d31741900a90ae", 6},
		{"21.75.31.124", "5a3cef4479e97358c9d31741900a90ae", 6},
		{"2001:db8:1234:5678::1", "32b2d74479e97358c9d31741900a90ab", 3},
	} {
		key := id
		key[15] = (key[15] & 0xf8) | test.low
		if got := RoutingID(key, netip.MustParseAddr(test.address), false); got != ID(decodeHex(t, test.want)) {
			t.Fatalf("%s: %x", test.address, got)
		}
	}
	for _, value := range []string{"127.0.0.1:1234", "[::1]:1234", "100.64.0.1:1", "192.0.2.1:1", "[2001:db8::1]:1", "[fe80::1]:1"} {
		if endpoint.Allowed(netip.MustParseAddrPort(value), false) {
			t.Fatalf("public contact accepted %s", value)
		}
	}
	if !endpoint.Allowed(netip.MustParseAddrPort("[::1]:1234"), true) {
		t.Fatal("named network rejected loopback")
	}
}

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestKeywordVectors(t *testing.T) {
	if norm.Version != "17.0.0" {
		t.Fatalf("normalization data = %s", norm.Version)
	}
	for _, test := range []struct {
		name string
		want []string
	}{
		{"The.Big_Sleep (1946) [1080p].mkv", []string{"the", "big", "sleep", "1946", "1080p"}},
		{"Avi.Love.avi", []string{"love"}},
		{"co\u00adop.TXT", []string{"coop"}},
		{"abc東京物def.mkv", []string{"abc", "東京", "京物", "def"}},
		{"Straße.ﬁnal.txt", []string{"strasse", "final"}},
		{"İstanbul", []string{"i\u0307stanbul"}},
		{"x² ½", []string{"x2"}},
	} {
		if got := Keywords(test.name); !slices.Equal(got, test.want) {
			t.Fatalf("%q: %v, want %v", test.name, got, test.want)
		}
	}
	if got := KeywordTarget("sleep", 0); got != ID(decodeHex(t, "f797b920611f6bebcb89cad846086177")) {
		t.Fatalf("sleep target %x", got)
	}
}

func TestSignedRecordVector(t *testing.T) {
	key, err := identity.NodeKeyFromSeed(decodeHex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
	if err != nil {
		t.Fatal(err)
	}
	target := KeywordTarget("sleep", 0)
	msg := &wire.Record{Expires: 1791936000, File: &wire.FileInfo{
		Root: decodeHex(t, "453b9482e0d4f14e084be18f10b4b16b0f61bfa2ffae0f6e48fc4a0e9bc3e394"),
		Size: 16, Name: "The.Big_Sleep (1946) [1080p].mkv",
	}}
	signed, err := SignRecord(key, wire.Kind_KEYWORD, target, 0, msg)
	if err != nil {
		t.Fatal(err)
	}
	want := decodeHex(t, "b1c5bcac6211b9e588444546096a6b4a817476d8103a32084162df8641ce5f8b7960c6196eec9e53ef5430e4ba978024b30bec48f02861507ce71c8d67b25102")
	if !bytes.Equal(signed.Sigs[0].Sig, want) {
		t.Fatalf("unexpected signature %x", signed.Sigs[0].Sig)
	}
	now := time.Unix(int64(msg.Expires)-3600, 0)
	if _, _, err := VerifyRecord(key.Public(), wire.Kind_KEYWORD, target, 0, signed, now, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyRecord(key.Public(), wire.Kind_KEYWORD, KeywordTarget("big", 0), 0, signed, now, true); err == nil {
		t.Fatal("signature replayed under another keyword")
	}
	signed.Sigs = append(signed.Sigs, signed.Sigs[0])
	if _, _, err := VerifyRecord(key.Public(), wire.Kind_KEYWORD, target, 0, signed, now, true); err == nil {
		t.Fatal("duplicate signature accepted")
	}
}

func testTransport(t *testing.T) (*transport.Transport, *identity.NodeKey) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	key, err := identity.GenerateNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := transport.NewTransport(pc, key, transport.Config{NetworkName: "kad-tests"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr, key
}

func TestSourceStoreOverAuthenticatedSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server, key := testTransport(t)
	client, clientKey := testTransport(t)
	listener, err := protocol.Listen(server, &wire.Hello{Caps: 4, Nat: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dialed, err := protocol.Dial(ctx, client, listener.Addr().(*net.UDPAddr), key.NodeID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	node := NewNode(Config{ID: key.NodeID(), Named: true, Index: true})
	served := make(chan error, 2)
	go func() {
		for range 2 {
			served <- incoming.ServeOne(ctx, node.Handler(incoming))
		}
	}()
	target := ID{1, 2, 3}
	answer := new(wire.KadAnswer)
	store := &wire.Store{Source: &wire.Peer{Ep4: []byte{1, 2, 3, 4, 0, 12}}, FileNames: []string{"sample"}}
	if err := dialed.Request(ctx, &wire.KadRequest{Target: target[:], Kind: wire.Kind_SOURCE, Store: store}, answer, true); err != nil {
		t.Fatal(err)
	}
	if !answer.Responsible || !slices.Equal(answer.Results, []wire.StoreResult{wire.StoreResult_STORED}) {
		t.Fatalf("store result %v", answer)
	}
	if err := dialed.Request(ctx, &wire.KadRequest{Target: target[:], Kind: wire.Kind_SOURCE, Search: &wire.Query{}}, answer, true); err != nil {
		t.Fatal(err)
	}
	if len(answer.Sources) != 1 || ID(answer.Sources[0].Id) != clientKey.NodeID() || !slices.Equal(answer.FileNames, []string{"sample"}) {
		t.Fatalf("search result %v", answer)
	}
	ep, err := endpoint.Parse(answer.Sources[0].Ep4)
	actual, _ := endpoint.UDP(incoming.RemoteAddr())
	if err != nil || ep != actual {
		t.Fatalf("published %v, actual %v, err %v", ep, actual, err)
	}
	for range 2 {
		if err := <-served; err != nil {
			t.Fatal(err)
		}
	}
}
