package filehash

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"lukechampine.com/blake3"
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
