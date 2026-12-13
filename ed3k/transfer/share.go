// Package transfer serves and downloads verified ed3k file data.
package transfer

import (
	"errors"
	"hash"
	"io"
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
