package identity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
)

// TestVerifyStrictUsesEntryBytes: VerifyStrict decides on the bytes it was
// given at entry. If the caller's buffers change after the strict checks (a
// data race in the caller), the equation must not run on the new bytes: here
// they become a small-order key with a signature that crypto/ed25519.Verify
// accepts and §10.7 forbids.
func TestVerifyStrictUsesEntryBytes(t *testing.T) {
	msg := vecSigned(t)
	smallA := unhex(t, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	smallSig := unhex(t, "f47e49f9d07ad2c1606b4d94067c41f9777d4ffda709b71da1d88628fce34d85"+
		"0600000000000000000000000000000000000000000000000000000000000000")
	if !ed25519.Verify(smallA, msg, smallSig) {
		t.Fatal("vector broken: crypto/ed25519.Verify rejects the small-order signature")
	}
	// Strictly valid encodings that fail the equation (the record's
	// signature under the second sample key).
	pub, sig := unhex(t, vecPub2), unhex(t, vecSig)
	testHookVerifyAfterChecks = func() {
		copy(pub, smallA)
		copy(sig, smallSig)
	}
	defer func() { testHookVerifyAfterChecks = nil }()
	err := VerifyStrict(pub, msg, sig)
	if !bytes.Equal(pub, smallA) {
		t.Fatal("hook did not run")
	}
	if !errors.Is(err, ErrEquation) {
		t.Errorf("VerifyStrict = %v, want ErrEquation for the bytes given at entry", err)
	}
}

func mustNodeID(t testing.TB, pub []byte) [NodeIDSize]byte {
	t.Helper()
	id, err := NodeID(pub)
	if err != nil {
		t.Fatalf("NodeID(%x): %v", pub, err)
	}
	return id
}

// TestNodeIDKeyLength: NodeID refuses a key that is not 32 bytes.
func TestNodeIDKeyLength(t *testing.T) {
	for _, n := range []int{0, 1, 31, 33, 64} {
		if _, err := NodeID(make([]byte, n)); !errors.Is(err, ErrKeyLength) {
			t.Errorf("len %d: got %v, want ErrKeyLength", n, err)
		}
	}
	if _, err := NodeID(unhex(t, vecPub1)); err != nil {
		t.Errorf("32-byte key: %v", err)
	}
}
