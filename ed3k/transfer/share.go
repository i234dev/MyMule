// Package transfer serves and downloads verified ed3k file data.
package transfer

import (
	"errors"
	"hash"
	"io"
	"unicode/utf8"

	"golang.org/x/crypto/md4"

	"mymule/ed3k/filehash"
)

const ed2kPartSize = 9728000

// SharedFile binds the contents of a local reader to its computed file identity.
type SharedFile struct {
	reader io.ReaderAt
	have   []byte
	tree   *filehash.Tree
	name   string
	alias  [16]byte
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
