package identity

import (
	"encoding/hex"
	"testing"
)

func TestDerivedHashVector(t *testing.T) {
	raw, _ := hex.DecodeString("cf617f4479e97358c9d31741900a90ae")
	id := [16]byte(raw)
	user := ED2KUserHash(id)
	if hex.EncodeToString(user[:]) != "cf617f44790ee97358c9d31741c16f2e" {
		t.Fatal(user)
	}
	if hint, ok := ED2KHint(user); !ok || hint != ObfID(id) {
		t.Fatal(hint, ok)
	}
	for _, i := range []int{5, 13, 14, 15} {
		changed := user
		changed[i] ^= 1
		if _, ok := ED2KHint(changed); ok {
			t.Fatal(i)
		}
	}
}
