package filehash

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"testing"

	"lukechampine.com/blake3"

	wire "mymule/ed3k/proto"
)

func TestPublishedTreeExamples(t *testing.T) {
	examples := []struct {
		size int
		root string
	}{
		{0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"},
		{100000, "f3eadfdb1a885faeaf4de1e409a3bc50ad12c2f6f9264014b208d4ed87233318"},
		{BlockSize + 1, "fad1c29152879b677f8ca0b2f7cae5a934bc0ebfb5ee642095723f09e5caa752"},
		{5 * BlockSize, "103f4e723c6f36531b9d0be6e48c8c9187dfd7a6f98917a9ca878b43bc52859b"},
		{5*BlockSize + 1000, "366dcda67caf63f9543a3f491264b7d5940cffbda5cae4545e3c8b60b4e1f07c"},
		{7 * BlockSize, "9d4d65ac18d289c0d8e9ef167f9b617c597e4b5ecf33c8694c66eb18ff716850"},
	}
	for _, example := range examples {
		data := make([]byte, example.size)
		for i := range data {
			data[i] = byte((i / 256) % 251)
		}
		tree, err := Build(bytes.NewReader(data), uint64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		root := tree.Root()
		if hex.EncodeToString(root[:]) != example.root || root != blake3.Sum256(data) {
			t.Fatalf("size %d: unexpected root %x", example.size, root)
		}
		n := blocks(tree.Size())
		if n <= 1 {
			if err := VerifySmall(root, tree.Size(), data); err != nil {
				t.Fatal(err)
			}
			continue
		}
		for first := uint64(0); first < n; first++ {
			for count := uint32(1); first+uint64(count) <= n; count++ {
				answer, err := tree.Proof(first, count)
				if err != nil {
					t.Fatal(err)
				}
				verified, err := VerifyProof(root, tree.Size(), first, count, answer)
				if err != nil {
					t.Fatalf("size %d, range %d+%d: %v", example.size, first, count, err)
				}
				for i := first; i < first+uint64(count); i++ {
					block := data[i*BlockSize : i*BlockSize+blockLength(tree.Size(), i)]
					if err := verified.VerifyBlock(i, block); err != nil {
						t.Fatal(err)
					}
				}
				answer.Cvs[0] ^= 1
				if _, err := VerifyProof(root, tree.Size(), first, count, answer); !errors.Is(err, ErrProof) {
					t.Fatalf("modified proof values accepted: %v", err)
				}
			}
		}
	}
}

// Every range of files up to 17 blocks: Proof verifies, a proof with an
// extra or missing value or a changed chaining value fails, and a sparse
// tree holding a range proves each of its subranges (§12.4).
func TestProofsAllRanges(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, size := range []uint64{BlockSize + 1, 2 * BlockSize, 3*BlockSize - 7, 5 * BlockSize, 7*BlockSize + 1000, 9 * BlockSize, 13*BlockSize + 1, 17 * BlockSize} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(r.Uint32())
		}
		tree, err := Build(bytes.NewReader(data), size)
		if err != nil {
			t.Fatal(err)
		}
		if tree.Root() != blake3.Sum256(data) {
			t.Fatalf("size %d root mismatch", size)
		}
		n := blocks(size)
		for first := uint64(0); first < n; first++ {
			for count := uint32(1); uint64(count) <= n-first; count++ {
				a, err := tree.Proof(first, count)
				if err != nil {
					t.Fatal(err)
				}
				v, err := VerifyProof(tree.Root(), size, first, count, a)
				if err != nil {
					t.Fatalf("size %d first %d count %d: %v", size, first, count, err)
				}
				for i := first; i < first+uint64(count); i++ {
					end := min(size, (i+1)*BlockSize)
					if v.VerifyBlock(i, data[i*BlockSize:end]) != nil {
						t.Fatal("block fails")
					}
				}
				// tamper: extra proof value, missing one, flipped bit
				bad := &wire.HashAnswer{Cvs: a.Cvs, Proof: append(append([]byte{}, a.Proof...), make([]byte, 32)...)}
				if _, err := VerifyProof(tree.Root(), size, first, count, bad); err == nil {
					t.Fatal("extra proof accepted")
				}
				if len(a.Proof) > 0 {
					bad.Proof = a.Proof[:len(a.Proof)-32]
					if _, err := VerifyProof(tree.Root(), size, first, count, bad); err == nil {
						t.Fatal("short proof accepted")
					}
				}
				bad.Proof = a.Proof
				bad.Cvs = append([]byte{}, a.Cvs...)
				bad.Cvs[0] ^= 1
				if _, err := VerifyProof(tree.Root(), size, first, count, bad); err == nil {
					t.Fatal("tampered cv accepted")
				}
				s := NewSparse(tree.Root(), size)
				if err := s.Add(first, count, a); err != nil {
					t.Fatal(err)
				}
				for f2 := first; f2 < first+uint64(count); f2++ {
					for c2 := uint32(1); uint64(c2) <= first+uint64(count)-f2; c2++ {
						b, err := s.Proof(f2, c2)
						if err != nil {
							t.Fatalf("sparse proof %d+%d from %d+%d: %v", f2, c2, first, count, err)
						}
						if _, err := VerifyProof(tree.Root(), size, f2, c2, b); err != nil {
							t.Fatal("sparse proof invalid")
						}
					}
				}
			}
		}
	}
}
