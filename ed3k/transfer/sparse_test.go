package transfer

import (
	"bytes"
	"errors"
	"testing"

	"mymule/ed3k/filehash"
	wire "mymule/ed3k/proto"
)

func TestSparseShare(t *testing.T) {
	data := bytes.Repeat([]byte{37}, 2*filehash.PieceSize+23)
	size := uint64(len(data))
	tree, err := filehash.Build(bytes.NewReader(data), size)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := tree.Proof(16, 16)
	if err != nil {
		t.Fatal(err)
	}
	clear(data[:filehash.PieceSize])
	partial, err := PartialFromProofs(bytes.NewReader(data[:2*filehash.PieceSize]), tree.Root(), size, "partial", map[uint64]*wire.HashAnswer{1: proof})
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(16); i < 32; i++ {
		for count := uint32(1); uint64(count) <= 32-i; count++ {
			p, err := partial.tree.Proof(i, count)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = filehash.VerifyProof(tree.Root(), size, i, count, p); err != nil {
				t.Fatal(i, count, err)
			}
		}
	}
	if _, err = partial.tree.Proof(0, 16); !errors.Is(err, filehash.ErrUnavailable) {
		t.Fatal(err)
	}
	proof.Cvs[0]++
	if _, err = PartialFromProofs(bytes.NewReader(data), tree.Root(), size, "partial", map[uint64]*wire.HashAnswer{1: proof}); !errors.Is(err, filehash.ErrProof) {
		t.Fatal(err)
	}
}
