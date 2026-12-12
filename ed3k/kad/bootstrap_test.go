package kad

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestBootstrapVector(t *testing.T) {
	file := decodeHex(t, "6564336b6e6f64010a300880e9b5d6061216cf617f4479e97358c9d31741900a90ae7c1f4b1512402a1081f17b149485"+
		"f8a972430b537f9810721220d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a1a440801"+
		"12402016f812ea867cc7933f6eabd71524a720f1a4e0ad9729d69306037c6296ed7d1007dc5f79e8948738d80a796c6a"+
		"ec19904b0d10a5670c277ae310d64722910b")
	key := decodeHex(t, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	now := time.Unix(1791849700, 0)
	contacts, err := ReadNodeFile(bytes.NewReader(file), key, "ed3k test", now, time.Hour)
	if err != nil || len(contacts) != 1 || contacts[0].Endpoint != netip.MustParseAddrPort("124.31.75.21:4672") {
		t.Fatalf("bootstrap contacts %v: %v", contacts, err)
	}
	if _, err := ReadNodeFile(bytes.NewReader(file), key, "other", now, time.Hour); err == nil {
		t.Fatal("wrong network accepted")
	}
	file[len(file)-1] ^= 1
	if _, err := ReadNodeFile(bytes.NewReader(file), key, "ed3k test", now, time.Hour); err == nil {
		t.Fatal("corrupt signature accepted")
	}
}
