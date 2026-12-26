package filehash

import (
	"bytes"
	"testing"
)

// A tree rebuilt from its kept block values proves what the first one did;
// damaged values are refused.
func TestLoadTree(t *testing.T) {
	for _, size := range []int{BlockSize + 1, 3 * BlockSize, 7*BlockSize + 99} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i * 7 >> 3)
		}
		tree, err := Build(bytes.NewReader(data), uint64(size))
		if err != nil {
			t.Fatal(err)
		}
		leaves := tree.AppendLeaves(nil)
		again, err := LoadTree(tree.Root(), uint64(size), leaves)
		if err != nil || again.Root() != tree.Root() {
			t.Fatal(size, err)
		}
		n := blocks(uint64(size))
		answer, err := again.Proof(0, uint32(n))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyProof(tree.Root(), uint64(size), 0, uint32(n), answer); err != nil {
			t.Fatal(err)
		}
		leaves[40] ^= 1
		if _, err := LoadTree(tree.Root(), uint64(size), leaves); err == nil {
			t.Fatal("damaged values taken")
		}
		if _, err := LoadTree(tree.Root(), uint64(size), leaves[32:]); err == nil {
			t.Fatal("short values taken")
		}
	}
}
