package transfer

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/protocol"
)

// Storage must support concurrent operations on disjoint ranges.
type Storage interface {
	io.ReaderAt
	io.WriterAt
}

var ErrIncomplete = errors.New("ed3k: missing verified blocks")

type assembly struct {
	dst    Storage
	legacy io.ReaderAt
	mu     sync.Mutex
	state  []byte
	done   int
}

func (a *assembly) claim(i uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state[i] != 0 {
		return false
	}
	a.state[i] = 1
	return true
}

func (a *assembly) finish(i uint64, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state[i] = 0
	if ok {
		a.state[i] = 2
		a.done++
	}
}

func (a *assembly) write(b []byte, off uint64) error {
	n, err := a.dst.WriteAt(b, int64(off))
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

// Assemble repairs a dedicated staging file, accepting local and legacy bytes
// only after checking the same proof as for network data. Callers must truncate
// to size before use and must not expose the file before success.
func Assemble(ctx context.Context, sessions []*protocol.Session, root filehash.Digest, size uint64, dst Storage, legacy io.ReaderAt) error {
	return (*Downloader)(nil).Assemble(ctx, sessions, root, size, dst, legacy)
}

func (d *Downloader) Assemble(ctx context.Context, sessions []*protocol.Session, root filehash.Digest, size uint64, dst Storage, legacy io.ReaderAt) error {
	if size == 0 {
		return filehash.VerifySmall(root, 0, nil)
	}
	if size > 1<<44 || dst == nil || len(sessions) == 0 || len(sessions) > 16 {
		return filehash.ErrRange
	}
	a := &assembly{dst: dst, legacy: legacy, state: make([]byte, 1+(size-1)/filehash.BlockSize)}
	if d != nil {
		d.mu.Lock()
		if d.jobs == nil {
			d.jobs = make(map[filehash.Digest]int)
		}
		d.jobs[root]++
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			if d.jobs[root]--; d.jobs[root] <= 0 {
				delete(d.jobs, root)
			}
			d.mu.Unlock()
		}()
	}
	var failures []error
	ready := make(map[*protocol.Session]bool)
	for _, s := range sessions {
		if s != nil {
			ready[s] = true
		}
	}
	// A worker may skip a claimed block whose owner subsequently fails.
	// Only healthy sources participate in the repair pass.
	for pass := 0; pass < 2 && len(ready) > 0; pass++ {
		type result struct {
			s   *protocol.Session
			err error
		}
		ch := make(chan result, len(ready))
		round, stop := context.WithCancel(ctx)
		for s := range ready {
			go func() {
				child, cancel := context.WithTimeout(round, 5*time.Hour)
				defer cancel()
				ch <- result{s, d.download(child, s, root, size, nil, a)}
			}()
		}
		for range len(ready) {
			r := <-ch
			a.mu.Lock()
			complete := a.done == len(a.state)
			a.mu.Unlock()
			if complete {
				stop()
			}
			if r.err != nil {
				delete(ready, r.s)
				failures = append(failures, r.err)
			}
		}
		stop()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if a.done == len(a.state) {
			return nil
		}
		if len(failures) == 0 {
			break
		}
	}
	return errors.Join(append(failures, ErrIncomplete)...)
}

// Partial advertises a snapshot of available pieces against a known tree.
// Every outgoing block is reverified even if the storage changes.
func (f *SharedFile) Partial(reader io.ReaderAt, have []byte) (*SharedFile, error) {
	if reader == nil || f.Size() == 0 || uint64(len(have)) != (1+(f.Size()-1)/filehash.PieceSize+7)/8 || len(have) > 512<<10 {
		return nil, filehash.ErrRange
	}
	return &SharedFile{reader: reader, tree: f.tree, name: f.name, have: append([]byte(nil), have...)}, nil
}

func (a *assembly) sizeProven() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state[len(a.state)-1] == 2
}
