package filehash

import (
	"errors"

	"lukechampine.com/blake3/guts"
	wire "mymule/ed3k/proto"
)

var ErrUnavailable = errors.New("ed3k: chaining values unavailable")

type position struct {
	level int
	index uint64
}

// Sparse holds only authenticated piece values and their siblings. Construct
// it before sharing and never mutate it while uploaders are reading.
type Sparse struct {
	root  Digest
	size  uint64
	nodes map[position][8]uint32
}

func NewSparse(root Digest, size uint64) *Sparse {
	return &Sparse{root, size, make(map[position][8]uint32)}
}

func (s *Sparse) Root() Digest { return s.root }
func (s *Sparse) Size() uint64 { return s.size }

// Add verifies the full proof before making even one value available.
func (s *Sparse) Add(first uint64, count uint32, a *wire.HashAnswer) error {
	r, err := VerifyProof(s.root, s.size, first, count, a)
	if err != nil {
		return err
	}
	for i, cv := range r.values {
		s.nodes[position{0, first + uint64(i)}] = cv
	}
	last := first + uint64(count) - 1
	proof := a.Proof
	n := blocks(s.size)
	for level := 0; n > 1; level++ {
		if first%2 != 0 {
			s.nodes[position{level, first - 1}] = decodeCV(proof)
			proof = proof[32:]
		}
		if last%2 == 0 && last+1 < n {
			s.nodes[position{level, last + 1}] = decodeCV(proof)
			proof = proof[32:]
		}
		for i := first &^ 1; i <= last; i += 2 {
			cv := s.nodes[position{level, i}]
			if i+1 < n {
				cv = guts.ChainingValue(parent(cv, s.nodes[position{level, i + 1}]))
			}
			s.nodes[position{level + 1, i / 2}] = cv
		}
		n, first, last = (n+1)/2, first/2, last/2
	}
	return nil
}

func (s *Sparse) VerifyBlock(i uint64, data []byte) error {
	cv, ok := s.nodes[position{0, i}]
	if !ok {
		return ErrUnavailable
	}
	if uint64(len(data)) != blockLength(s.size, i) || guts.ChainingValue(blockNode(data, i*(BlockSize/guts.ChunkSize))) != cv {
		return ErrBlock
	}
	return nil
}

func (s *Sparse) Proof(first uint64, count uint32) (*wire.HashAnswer, error) {
	n := blocks(s.size)
	if !validRange(n, first, count) {
		return nil, ErrRange
	}
	a := new(wire.HashAnswer)
	last := first + uint64(count) - 1
	for i := first; i <= last; i++ {
		cv, ok := s.nodes[position{0, i}]
		if !ok {
			return nil, ErrUnavailable
		}
		a.Cvs = appendCV(a.Cvs, cv)
	}
	for level := 0; n > 1; level++ {
		if first%2 != 0 {
			cv, ok := s.nodes[position{level, first - 1}]
			if !ok {
				return nil, ErrUnavailable
			}
			a.Proof = appendCV(a.Proof, cv)
		}
		if last%2 == 0 && last+1 < n {
			cv, ok := s.nodes[position{level, last + 1}]
			if !ok {
				return nil, ErrUnavailable
			}
			a.Proof = appendCV(a.Proof, cv)
		}
		n, first, last = (n+1)/2, first/2, last/2
	}
	return a, nil
}
