package transfer

import (
	"context"
	"errors"
	"io"
	"slices"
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

// A Chooser is a Storage that shares the file with another network. Wants
// reports whether the block at off may be fetched now; an unwanted one is
// asked about again as the job goes on. Checked tells that the bytes held at
// off were read and match the root.
type Chooser interface {
	Wants(off int64, n int) bool
	Checked(off int64, n int)
}

// ErrUnwanted is returned by a Chooser's WriteAt for a block it no longer
// wants: the source is not to blame and the job goes on.
var ErrUnwanted = errors.New("ed3k: block not wanted now")

var ErrIncomplete = errors.New("ed3k: missing verified blocks")

type assembly struct {
	dst    Storage
	legacy io.ReaderAt
	mu     sync.Mutex
	state  []byte
	done   int
	hashes rangeCache
	// For a worker started by a SlotOffer (Downloader.Offer): the job's
	// size and lifetime; Assemble waits for such workers before it returns.
	size       uint64
	ctx        context.Context
	workers    sync.WaitGroup
	offerEnded chan struct{} // a worker outside the round returned
	// active counts workers by uploader. Two sessions of the same peer
	// share one stream turn, so only one can supply values at a time.
	// changed is closed when
	// a block ends or a worker leaves (review X31). out holds sources
	// whose values went with an unproven size (§12.3).
	active        map[nodeID]int
	blocked       int // waiting for another file to release the uploader
	waitingValues int // workers waiting solely for hashes in the current sweep
	changed       chan struct{}
	out           map[nodeID]bool
}

func (a *assembly) notifyLocked() {
	if a.changed != nil {
		close(a.changed)
	}
	a.changed = make(chan struct{})
	a.waitingValues = 0
}

// watch returns a channel closed at the next change.
func (a *assembly) watch() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.changed == nil {
		a.changed = make(chan struct{})
	}
	return a.changed
}

func (a *assembly) join(peer nodeID) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active == nil {
		a.active = make(map[nodeID]int)
	}
	a.active[peer]++
}

func (a *assembly) hasWorkers() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.active) > 0 || a.blocked > 0
}

func (a *assembly) leave(peer nodeID) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.removeActiveLocked(peer)
}

func (a *assembly) removeActiveLocked(peer nodeID) {
	a.active[peer]--
	if a.active[peer] == 0 {
		delete(a.active, peer)
	}
	a.notifyLocked()
}

// Two files may hold opposite uploaders. Waiting for hashes from a
// worker blocked on the other file's stream turn would stall both jobs.
func (a *assembly) blockTurn(peer nodeID) func() {
	a.mu.Lock()
	a.blocked++
	a.removeActiveLocked(peer)
	a.mu.Unlock()
	return func() {
		a.mu.Lock()
		a.blocked--
		a.active[peer]++
		a.mu.Unlock()
	}
}

// waitForValues lets the last stalled worker leave, waking the others.
// A change during the sweep means the caller must rescan immediately.
func (a *assembly) waitForValues(wake <-chan struct{}) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if wake != a.changed {
		return true
	}
	if a.waitingValues+1 >= len(a.active) {
		return false
	}
	a.waitingValues++
	return true
}

func (a *assembly) endWait(wake <-chan struct{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if wake == a.changed {
		a.waitingValues--
	}
}

func (a *assembly) complete() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.done == len(a.state)
}

func (a *assembly) exclude(peer nodeID) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.out == nil {
		a.out = make(map[nodeID]bool)
	}
	a.out[peer] = true
	a.notifyLocked()
}

func (a *assembly) excluded(peer nodeID) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.out[peer]
}

func (a *assembly) isDone(i uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state[i] == 2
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
	a.notifyLocked()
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
	return d.AssembleFrom(ctx, sessions, nil, root, size, dst, legacy)
}

// maxJobSources bounds the sources of one job, late ones included.
const maxJobSources = 16

// After the file is complete, let other sources exchange done and FIN.
// Bound the wait for sources still queued or unresponsive.
const completionGrace = time.Second

// AssembleFrom is Assemble with sources that may arrive while the job runs:
// each session received on late starts a worker like the initial ones, so a
// slow dial or punch need not hold up the sources already connected. late
// is read until it is closed, the job completes or ctx ends; with sessions
// empty the job starts with the first late one. Sessions beyond 16 in all,
// nil ones and repeats are ignored. AssembleFrom stops reading late when it
// returns, so the caller sends with a select on ctx or into a buffer.
func (d *Downloader) AssembleFrom(ctx context.Context, sessions []*protocol.Session, late <-chan *protocol.Session, root filehash.Digest, size uint64, dst Storage, legacy io.ReaderAt) error {
	if size == 0 {
		return filehash.VerifySmall(root, 0, nil)
	}
	if size > 1<<44 || dst == nil || len(sessions) == 0 && late == nil || len(sessions) > maxJobSources {
		return filehash.ErrRange
	}
	jobCtx, endJob := context.WithCancel(ctx)
	defer endJob()
	a := &assembly{dst: dst, legacy: legacy, state: make([]byte, 1+(size-1)/filehash.BlockSize), size: size, ctx: jobCtx, offerEnded: make(chan struct{}, 1)}
	if d != nil {
		d.mu.Lock()
		if d.jobs == nil {
			d.jobs = make(map[filehash.Digest][]*assembly)
		}
		d.jobs[root] = append(d.jobs[root], a)
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			if d.jobs[root] = slices.DeleteFunc(d.jobs[root], func(j *assembly) bool { return j == a }); len(d.jobs[root]) == 0 {
				delete(d.jobs, root)
			}
			d.mu.Unlock()
			// No offer joins the job from here on; end those that did.
			endJob()
			a.workers.Wait()
		}()
	}
	var failures []error
	ready := make(map[*protocol.Session]bool)
	seen := make(map[*protocol.Session]bool)
	for _, s := range sessions {
		if s != nil {
			ready[s], seen[s] = true, true
		}
	}
	// A worker may skip a claimed block whose owner subsequently fails.
	// Only healthy sources participate in the repair pass.
	for pass := 0; pass < 2 && (len(ready) > 0 || late != nil); pass++ {
		type result struct {
			s   *protocol.Session
			err error
		}
		ch := make(chan result, maxJobSources)
		round, stop := context.WithCancel(jobCtx)
		running := 0
		start := func(s *protocol.Session) {
			running++
			a.join(s.PeerNodeID())
			go func() {
				child, cancel := context.WithTimeout(round, 5*time.Hour)
				defer cancel()
				err := d.download(child, s, root, size, nil, a, nil)
				a.leave(s.PeerNodeID())
				ch <- result{s, err}
			}()
		}
		for s := range ready {
			start(s)
		}
		ended := ctx.Done()
		var grace <-chan time.Time
		for running > 0 || late != nil || a.hasWorkers() {
			select {
			case <-a.offerEnded:
				// An accepted offer can outlive the last dial, or complete
				// the job while ordinary workers are still queued.
			case r := <-ch:
				running--
				if r.err != nil {
					delete(ready, r.s)
					failures = append(failures, r.err)
				}
			case s, ok := <-late:
				switch {
				case !ok:
					late = nil
				case s != nil && !seen[s] && len(seen) < maxJobSources && !a.complete():
					ready[s], seen[s] = true, true
					start(s)
				}
			case <-ended:
				ended, late = nil, nil
			case <-grace:
				endJob()
			}
			if a.complete() {
				late = nil
				if grace == nil && a.hasWorkers() {
					grace = time.After(completionGrace)
				}
			}
		}
		stop()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if a.complete() {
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
