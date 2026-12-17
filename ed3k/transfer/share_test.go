package transfer

import (
	"encoding/hex"
	"io"
	"testing"

	"golang.org/x/crypto/md4"
)

// §7.4 vectors (tests/vectors-v1.md at 4e1f73e): files of zero bytes.
func TestED2KZeroByteVectors(t *testing.T) {
	for _, v := range []struct {
		size int
		hash string
	}{
		{0, "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{9727999, "ac44b93fc9aff773ab0005c911f8396f"},
		{9728000, "fc21d9af828f92a8df64beac3357425d"},
		{19456000, "114b21c63a74b6ca922291a11177dd5c"},
	} {
		w := &ed2kWriter{part: md4.New(), root: md4.New()}
		if _, err := io.Copy(w, io.LimitReader(zeros{}, int64(v.size))); err != nil {
			t.Fatal(err)
		}
		if got := w.sum(); hex.EncodeToString(got[:]) != v.hash {
			t.Fatalf("size %d: %x", v.size, got)
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
