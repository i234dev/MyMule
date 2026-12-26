// Package filehash implements ed3k file roots and block proofs (§7 and §12.4).
package filehash

import (
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"slices"

	"lukechampine.com/blake3"
	"lukechampine.com/blake3/guts"

	wire "mymule/ed3k/proto"
)

const (
	BlockSize    = 256 << 10
	PieceSize    = 4 << 20
	MaxHashCount = 32000
	// MaxQueuedHashCount bounds a HashRequest while the downloader is
	// queued (rank above 0); a larger one is answered BUSY (§12.4).
	MaxQueuedHashCount = 1024
)

type Digest = [32]byte

var (
	ErrRange = errors.New("ed3k filehash: invalid block range")
	ErrProof = errors.New("ed3k filehash: invalid hash proof")
	ErrBlock = errors.New("ed3k filehash: block does not match the file")
)

// Tree holds the chaining values needed to answer HashRequest for a file.
type Tree struct {
	root   Digest
	size   uint64
	levels [][][8]uint32
}

// Build reads exactly size bytes and builds their block-level tree.
func Build(r io.Reader, size uint64) (*Tree, error) {
	tree := &Tree{size: size}
	n := blocks(size)
	if n == 0 {
		tree.root = blake3.Sum256(nil)
		return tree, nil
	}
	buf := make([]byte, min(size, BlockSize))
	var leaves [][8]uint32
	var node guts.Node
	for index := uint64(0); index < n; index++ {
		block := buf[:blockLength(size, index)]
		if _, err := io.ReadFull(r, block); err != nil {
			return nil, err
		}
		node = blockNode(block, index*(BlockSize/guts.ChunkSize))
		leaves = append(leaves, guts.ChainingValue(node))
	}
	tree.build(leaves, node)
	return tree, nil
}

// build makes the levels above the leaves; node is the last leaf's, the root
// of a file of one block.
func (t *Tree) build(leaves [][8]uint32, node guts.Node) {
	t.levels = append(t.levels, leaves)
	for len(leaves) > 1 {
		parents := make([][8]uint32, (len(leaves)+1)/2)
		for j := 0; j < len(leaves)/2; j++ {
			node = parent(leaves[2*j], leaves[2*j+1])
			parents[j] = guts.ChainingValue(node)
		}
		if len(leaves)%2 != 0 {
			parents[len(parents)-1] = leaves[len(leaves)-1]
		}
		t.levels = append(t.levels, parents)
		leaves = parents
	}
	t.root = rootDigest(node)
}

// AppendLeaves appends the tree's block values, 32 B each: with the size and
// the root all there is to keep of it (LoadTree).
func (t *Tree) AppendLeaves(dst []byte) []byte {
	if len(t.levels) == 0 {
		return dst
	}
	dst = slices.Grow(dst, 32*len(t.levels[0]))
	for _, cv := range t.levels[0] {
		dst = appendCV(dst, cv)
	}
	return dst
}

// LoadTree rebuilds the tree of a file of more than one block from what
// AppendLeaves gave. Values that do not give root are refused.
func LoadTree(root Digest, size uint64, leaves []byte) (*Tree, error) {
	n := blocks(size)
	if n < 2 || uint64(len(leaves)) != 32*n {
		return nil, ErrRange
	}
	cvs := make([][8]uint32, n)
	for i := range cvs {
		for j := range cvs[i] {
			cvs[i][j] = binary.LittleEndian.Uint32(leaves[32*i+4*j:])
		}
	}
	t := &Tree{size: size}
	t.build(cvs, guts.Node{})
	if t.root != root {
		return nil, ErrProof
	}
	return t, nil
}

func (t *Tree) Root() Digest { return t.root }
func (t *Tree) Size() uint64 { return t.size }

// VerifyBlock checks a block from its original file against the indexed tree.
func (t *Tree) VerifyBlock(index uint64, data []byte) error {
	if index >= blocks(t.size) {
		return ErrRange
	}
	if uint64(len(data)) != blockLength(t.size, index) ||
		guts.ChainingValue(blockNode(data, index*(BlockSize/guts.ChunkSize))) != t.levels[0][index] {
		return ErrBlock
	}
	return nil
}

func blocks(size uint64) uint64 {
	n := size / BlockSize
	if size%BlockSize != 0 {
		n++
	}
	return n
}

func blockLength(size, index uint64) uint64 {
	return min(size-index*BlockSize, BlockSize)
}

func blockNode(data []byte, counter uint64) guts.Node {
	const parallelBytes = guts.MaxSIMD * guts.ChunkSize
	if len(data) <= parallelBytes {
		return guts.CompressSlice(data, &guts.IV, counter, 0)
	}
	chunksBeforeLast := (len(data) - 1) / guts.ChunkSize
	leftChunks := 1 << (bits.Len(uint(chunksBeforeLast)) - 1)
	leftSize := leftChunks * guts.ChunkSize
	left := blockNode(data[:leftSize], counter)
	right := blockNode(data[leftSize:], counter+uint64(leftChunks))
	return parent(guts.ChainingValue(left), guts.ChainingValue(right))
}

func parent(left, right [8]uint32) guts.Node {
	return guts.ParentNode(left, right, &guts.IV, 0)
}

func rootDigest(node guts.Node) Digest {
	node.Flags |= guts.FlagRoot
	words := guts.WordsToBytes(guts.CompressNode(node))
	return Digest(words[:32])
}

func appendCV(dst []byte, cv [8]uint32) []byte {
	for _, word := range cv {
		dst = binary.LittleEndian.AppendUint32(dst, word)
	}
	return dst
}

func decodeCV(src []byte) (cv [8]uint32) {
	for i := range cv {
		cv[i] = binary.LittleEndian.Uint32(src[4*i:])
	}
	return cv
}

func validRange(total, first uint64, count uint32) bool {
	return total > 1 && first < total && count > 0 && count <= MaxHashCount && uint64(count) <= total-first
}

// Proof answers a HashRequest with exactly the requested values and the
// necessary siblings, in the order defined by §12.4.
func (t *Tree) Proof(first uint64, count uint32) (*wire.HashAnswer, error) {
	if !validRange(blocks(t.size), first, count) {
		return nil, ErrRange
	}
	last := first + uint64(count) - 1
	answer := &wire.HashAnswer{Cvs: make([]byte, 0, int(count)*32)}
	for _, cv := range t.levels[0][first : last+1] {
		answer.Cvs = appendCV(answer.Cvs, cv)
	}
	for _, level := range t.levels[:len(t.levels)-1] {
		if first%2 != 0 {
			answer.Proof = appendCV(answer.Proof, level[first-1])
		}
		if last%2 == 0 && last+1 < uint64(len(level)) {
			answer.Proof = appendCV(answer.Proof, level[last+1])
		}
		first, last = first/2, last/2
	}
	return answer, nil
}

// VerifiedRange holds a proof authenticated against a root and a claimed size.
// VerifyBlock also checks the actual length of each requested block.
type VerifiedRange struct {
	first, size uint64
	values      [][8]uint32
}

// VerifyProof validates the layout and checks the provided chaining values
// against the expected root before returning a block verifier.
func VerifyProof(root Digest, size, first uint64, count uint32, answer *wire.HashAnswer) (*VerifiedRange, error) {
	n := blocks(size)
	if !validRange(n, first, count) {
		return nil, ErrRange
	}
	if answer == nil || len(answer.Cvs) != int(count)*32 || len(answer.Proof)%32 != 0 {
		return nil, ErrProof
	}
	leaf := make([][8]uint32, count)
	for i := range leaf {
		leaf[i] = decodeCV(answer.Cvs[32*i:])
	}
	known := leaf
	proof := answer.Proof
	start, end := first, first+uint64(count)-1
	var node guts.Node
	for n > 1 {
		next := make([][8]uint32, 0, (len(known)+2)/2)
		for index := start &^ 1; index <= end; index += 2 {
			var left [8]uint32
			if index < start {
				if len(proof) < 32 {
					return nil, ErrProof
				}
				left, proof = decodeCV(proof), proof[32:]
			} else {
				left = known[index-start]
			}
			if index+1 == n {
				next = append(next, left)
				break
			}
			var right [8]uint32
			if index+1 > end {
				if len(proof) < 32 {
					return nil, ErrProof
				}
				right, proof = decodeCV(proof), proof[32:]
			} else {
				right = known[index+1-start]
			}
			node = parent(left, right)
			next = append(next, guts.ChainingValue(node))
		}
		known, n, start, end = next, (n+1)/2, start/2, end/2
	}
	if len(proof) != 0 || rootDigest(node) != root {
		return nil, ErrProof
	}
	return &VerifiedRange{first: first, size: size, values: leaf}, nil
}

// Covers reports whether r holds the value of block index. A nil range
// covers nothing.
func (r *VerifiedRange) Covers(index uint64) bool {
	return r != nil && index >= r.first && index-r.first < uint64(len(r.values))
}

// VerifyBlock verifies a complete block at its file position.
func (r *VerifiedRange) VerifyBlock(index uint64, data []byte) error {
	if index < r.first || index-r.first >= uint64(len(r.values)) {
		return ErrRange
	}
	if uint64(len(data)) != blockLength(r.size, index) ||
		guts.ChainingValue(blockNode(data, index*(BlockSize/guts.ChunkSize))) != r.values[index-r.first] {
		return ErrBlock
	}
	return nil
}

// VerifySmall verifies a file of at most one block without a HashRequest.
func VerifySmall(root Digest, size uint64, data []byte) error {
	if size > BlockSize {
		return ErrRange
	}
	if uint64(len(data)) != size || blake3.Sum256(data) != root {
		return ErrBlock
	}
	return nil
}
