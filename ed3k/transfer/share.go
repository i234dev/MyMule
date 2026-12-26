// Package transfer serves and downloads verified ed3k file data.
package transfer

import (
	"errors"
	"hash"
	"io"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/md4"

	"mymule/ed3k/filehash"
	wire "mymule/ed3k/proto"
)

const ed2kPartSize = 9728000

// SharedFile binds the contents of a local reader to its computed file identity.
type SharedFile struct {
	reader io.ReaderAt
	have   []byte
	tree   interface {
		Root() filehash.Digest
		Size() uint64
		Proof(uint64, uint32) (*wire.HashAnswer, error)
		VerifyBlock(uint64, []byte) error
	}
	name  string
	alias [16]byte
	// unreadable holds pieces whose last read failed or hung (§12.2).
	mu         sync.Mutex
	unreadable map[uint64]bool
	held       uint64 // pieces held, counted once (have never changes)
}

// mark notes the outcome of reading a block of piece.
func (f *SharedFile) mark(piece uint64, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ok {
		delete(f.unreadable, piece)
		return
	}
	if f.unreadable == nil {
		f.unreadable = make(map[uint64]bool)
	}
	f.unreadable[piece] = true
}

// readable reports whether some held piece may be read: not every one of
// them failed its last read (§12.5: no SlotOffer for a file with no readable
// piece).
func (f *SharedFile) readable() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.unreadable) == 0 {
		return true
	}
	if f.held == 0 {
		pieces := 1 + (f.Size()-1)/filehash.PieceSize
		f.held = pieces
		if len(f.have) > 0 {
			f.held = 0
			for i := uint64(0); i < pieces; i++ {
				if hasPiece(f.have, i*filehash.PieceSize) {
					f.held++
				}
			}
		}
	}
	return f.held > uint64(len(f.unreadable))
}

// IndexFile indexes a complete local file. The reader must stay open while shared.
func IndexFile(reader io.ReaderAt, size int64, name string) (*SharedFile, error) {
	if reader == nil || size < 0 || len(name) > 255 || !utf8.ValidString(name) {
		return nil, errors.New("ed3k transfer: invalid local file")
	}
	legacy := &ed2kWriter{part: md4.New(), root: md4.New()}
	tree, err := filehash.Build(io.TeeReader(io.NewSectionReader(reader, 0, size), legacy), uint64(size))
	if err != nil {
		return nil, err
	}
	return &SharedFile{reader: reader, tree: tree, name: name, alias: legacy.sum()}, nil
}

// Tree is the hash tree of a complete file indexed by IndexFile, to be kept
// for OpenShared; nil for any other.
func (f *SharedFile) Tree() *filehash.Tree {
	t, _ := f.tree.(*filehash.Tree)
	return t
}

// OpenShared shares a complete local file indexed before, without reading it
// again. load gives its hash tree when a peer asks for data or proofs, so a
// large library's trees need not stay in memory; every block read is checked
// against the tree before it is sent, as for IndexFile.
func OpenShared(reader io.ReaderAt, root filehash.Digest, size uint64, name string, alias [16]byte, load func() (*filehash.Tree, error)) (*SharedFile, error) {
	if reader == nil || load == nil || size > 1<<44 || len(name) > 255 || !utf8.ValidString(name) {
		return nil, errors.New("ed3k transfer: invalid local file")
	}
	return &SharedFile{reader: reader, tree: &storedTree{root, size, load}, name: name, alias: alias}, nil
}

// A storedTree is a file's tree kept by the caller of OpenShared.
type storedTree struct {
	root filehash.Digest
	size uint64
	load func() (*filehash.Tree, error)
}

func (t *storedTree) Root() filehash.Digest { return t.root }
func (t *storedTree) Size() uint64          { return t.size }

func (t *storedTree) tree() (*filehash.Tree, error) {
	tree, err := t.load()
	if err == nil && (tree == nil || tree.Root() != t.root || tree.Size() != t.size) {
		err = filehash.ErrProof
	}
	return tree, err
}

func (t *storedTree) Proof(first uint64, count uint32) (*wire.HashAnswer, error) {
	tree, err := t.tree()
	if err != nil {
		return nil, err
	}
	return tree.Proof(first, count)
}

func (t *storedTree) VerifyBlock(index uint64, data []byte) error {
	tree, err := t.tree()
	if err != nil {
		return err
	}
	return tree.VerifyBlock(index, data)
}

func (f *SharedFile) Root() filehash.Digest { return f.tree.Root() }
func (f *SharedFile) Size() uint64          { return f.tree.Size() }
func (f *SharedFile) ED2K() [16]byte        { return f.alias }

type ed2kWriter struct {
	part, root hash.Hash
	position   int
	multiple   bool
}

func (w *ed2kWriter) Write(data []byte) (int, error) {
	n := len(data)
	for len(data) > 0 {
		count := min(len(data), ed2kPartSize-w.position)
		w.part.Write(data[:count])
		data = data[count:]
		w.position += count
		if w.position == ed2kPartSize {
			w.root.Write(w.part.Sum(nil))
			w.part.Reset()
			w.position = 0
			w.multiple = true
		}
	}
	return n, nil
}

func (w *ed2kWriter) sum() [16]byte {
	part := w.part.Sum(nil)
	if !w.multiple {
		return [16]byte(part)
	}
	w.root.Write(part) // Includes the empty part on exact multiples.
	return [16]byte(w.root.Sum(nil))
}

// PartialFromProofs checks each supplied piece against a separate root-bound
// proof. It requires neither the complete file nor a precomputed full tree.
func PartialFromProofs(reader io.ReaderAt, root filehash.Digest, size uint64, name string, pieces map[uint64]*wire.HashAnswer) (*SharedFile, error) {
	if reader == nil || size <= filehash.BlockSize || size > 1<<44 || len(pieces) == 0 || len(name) > 255 || !utf8.ValidString(name) {
		return nil, filehash.ErrRange
	}
	tree := filehash.NewSparse(root, size)
	n := 1 + (size-1)/filehash.BlockSize
	total := 1 + (size-1)/filehash.PieceSize
	have := make([]byte, (total+7)/8)
	buf := make([]byte, filehash.BlockSize)
	const per = filehash.PieceSize / filehash.BlockSize
	for piece, answer := range pieces {
		if piece >= total {
			return nil, filehash.ErrRange
		}
		first := piece * per
		count := min(per, n-first)
		if err := tree.Add(first, uint32(count), answer); err != nil {
			return nil, err
		}
		for i := first; i < first+count; i++ {
			offset := i * filehash.BlockSize
			b := buf[:min(filehash.BlockSize, size-offset)]
			if got, _ := reader.ReadAt(b, int64(offset)); got != len(b) || tree.VerifyBlock(i, b) != nil {
				return nil, filehash.ErrBlock
			}
		}
		have[piece/8] |= 1 << (piece % 8)
	}
	return &SharedFile{reader: reader, tree: tree, name: name, have: have}, nil
}
