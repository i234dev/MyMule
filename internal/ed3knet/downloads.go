package ed3knet

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/node"
	wire "mymule/ed3k/proto"

	"mymule/internal/download"
	"mymule/internal/ed2k"
	"mymule/internal/netutil"
	"mymule/internal/safe"
	"mymule/internal/server"
)

// Bringing data from ed3k for the downloads, which go on from eD2K meanwhile.

// Timing, variables for tests.
var (
	wantsEvery  = 5 * time.Second
	retryAfter  = 10 * time.Minute // a download's next try, after no source or an error
	tryUnproven = 15 * time.Minute // for one of several roots claimed
	tryProven   = 2 * time.Hour    // the same, once a part of it was right
	findAgain   = 30 * time.Minute // looking for the root of a file by its name
)

// maxJobs is how many downloads run on ed3k at a time, most of them waiting
// in queues, and maxStarts how many start, with a search, at each look.
const (
	maxJobs   = 60
	maxStarts = 2
)

// maxClaims is how many roots are remembered for one eD2K file, and
// maxPairs for how many files.
const (
	maxClaims = 5
	maxPairs  = 20000
)

// pairs remembers which roots links and searches named for eD2K files.
type pairs struct {
	mu     sync.Mutex
	claims map[pairKey][]filehash.Digest
	order  []pairKey
}

type pairKey struct {
	hash ed2k.Hash
	size int64
}

func (p *pairs) add(h ed2k.Hash, size int64, root filehash.Digest) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := pairKey{h, size}
	have, known := p.claims[k]
	if slices.Contains(have, root) {
		return
	}
	if len(have) >= maxClaims {
		have = have[1:] // false ones must not keep the right one out
	}
	if p.claims == nil {
		p.claims = map[pairKey][]filehash.Digest{}
	}
	if !known {
		if len(p.order) >= maxPairs {
			delete(p.claims, p.order[0])
			p.order = p.order[1:]
		}
		p.order = append(p.order, k)
	}
	p.claims[k] = append(have, root)
}

func (p *pairs) drop(h ed2k.Hash, size int64, root filehash.Digest) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := pairKey{h, size}
	if have, known := p.claims[k]; known {
		p.claims[k] = slices.DeleteFunc(slices.Clone(have), func(r filehash.Digest) bool { return r == root })
	}
}

func (p *pairs) get(h ed2k.Hash, size int64) []filehash.Digest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.claims[pairKey{h, size}])
}

// A job is what ed3k does for one download.
type job struct {
	running bool
	active  bool // it knows a root and looks for its data
	root    filehash.Digest
	cancel  context.CancelFunc
	next    time.Time                     // not started again before
	find    time.Time                     // its root is not looked for again before
	tried   map[filehash.Digest]time.Time // when each claimed root was
}

func (e *Engine) runDownloads(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for sleep(ctx, wantsEvery) {
		dl := e.cfg.Downloads()
		if dl == nil {
			continue
		}
		wants := dl.ED3KWants()
		now := time.Now()
		// The manager is asked without e.mu (see PreferED3K).
		stop := map[ed2k.Hash]bool{}
		for _, h := range e.running() {
			stop[h] = !dl.ED3KRunning(h)
		}
		e.mu.Lock()
		running, starts := 0, 0
		for h, j := range e.jobs {
			if j.running {
				running++
				if stop[h] {
					j.cancel()
				}
			} else if !slices.ContainsFunc(wants, func(w download.ED3KWant) bool { return w.Hash == h }) {
				delete(e.jobs, h)
			}
		}
		// In order of priority; of the same one, who waited longest first.
		slices.SortStableFunc(wants, func(a, b download.ED3KWant) int {
			if a.Priority != b.Priority {
				return b.Priority - a.Priority
			}
			return e.nextLocked(a.Hash).Compare(e.nextLocked(b.Hash))
		})
		for _, w := range wants {
			if running >= maxJobs || starts >= maxStarts {
				break
			}
			j := e.jobs[w.Hash]
			if j == nil {
				j = &job{}
				e.jobs[w.Hash] = j
			}
			if j.running || now.Before(j.next) {
				continue
			}
			running++
			starts++
			jctx, cancel := context.WithCancel(ctx)
			j.running, j.cancel = true, cancel
			wg.Go(func() {
				defer cancel()
				next := time.Now().Add(retryAfter)
				safe.Catch(e.cfg.Log, "ed3k download", func() { next = e.download(jctx, dl, w, j) })
				e.mu.Lock()
				j.running, j.active, j.next = false, false, next
				e.mu.Unlock()
			})
		}
		e.mu.Unlock()
	}
}

func (e *Engine) running() []ed2k.Hash {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []ed2k.Hash
	for h, j := range e.jobs {
		if j.running {
			out = append(out, h)
		}
	}
	return out
}

func (e *Engine) nextLocked(h ed2k.Hash) time.Time {
	if j := e.jobs[h]; j != nil {
		return j.next
	}
	return time.Time{}
}

// download gets what it can of one download and returns when to try again.
func (e *Engine) download(ctx context.Context, dl Downloads, w download.ED3KWant, j *job) time.Time {
	claims := e.claims(dl, w)
	// Looked for again even when some are known: they may be false.
	if !slices.ContainsFunc(claims, func(r filehash.Digest) bool { return j.tried[r].IsZero() }) && !time.Now().Before(j.find) {
		j.find = time.Now().Add(findAgain)
		e.findRoots(ctx, w)
		claims = e.claims(dl, w)
	}
	if len(claims) == 0 {
		return j.find
	}
	// One at a time, the one not tried for longest, and none for long: a false
	// one whose source trickles must not keep the right one waiting.
	root := slices.MinFunc(claims, func(a, b filehash.Digest) int { return j.tried[a].Compare(j.tried[b]) })
	if j.tried == nil {
		j.tried = map[filehash.Digest]time.Time{}
	}
	j.tried[root] = time.Now()
	f := dl.ED3KOpen(w.Hash, root)
	if f == nil {
		return time.Now().Add(time.Minute) // stopped, or that root was wrong
	}
	defer f.Close()
	e.mu.Lock()
	j.active, j.root = true, root
	e.mu.Unlock()
	// Everything may be here already, only the eD2K part hashes missing.
	if err := f.Complete(ctx); err != nil {
		e.cfg.Debug("ed3k: %s: %v", w.Name, err)
	}
	if !dl.ED3KRunning(w.Hash) {
		return time.Now().Add(time.Minute)
	}
	in := &counting{ED3KFile: f}
	tryCtx, others := ctx, len(claims) > 1
	if others {
		limit := tryUnproven
		if f.Proven() {
			limit = tryProven
		}
		var cancel context.CancelFunc
		tryCtx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	err := e.node.Resume(tryCtx, nil, root, uint64(w.Size), in, f.Unchecked())
	if err == nil {
		err = f.Complete(ctx)
	}
	var kept *node.SourcesKeptError
	switch {
	case err == nil:
		e.cfg.Debug("ed3k: %s: all of it is here", w.Name)
	case errors.Is(err, download.ErrPairFalse) || f.Bad():
		e.pairs.drop(w.Hash, w.Size, root)
		e.cfg.Log("%s: the ed3k file named for it is another file; not used any more", w.Name)
		return time.Now().Add(time.Minute)
	case others && ctx.Err() == nil:
		e.cfg.Debug("ed3k: %s: %v; trying another root", w.Name, err)
		return time.Now().Add(min(retryAfter, time.Minute))
	case errors.As(err, &kept):
		return later(time.Now().Add(retryAfter), kept.Retry)
	case ctx.Err() == nil:
		e.cfg.Debug("ed3k: %s: %v", w.Name, err)
		if in.n.Load() > 0 {
			return time.Now().Add(min(retryAfter, time.Minute)) // it goes on
		}
	}
	return time.Now().Add(retryAfter)
}

// counting counts what one try writes.
type counting struct {
	*download.ED3KFile
	n atomic.Int64
}

func (c *counting) WriteAt(p []byte, off int64) (int, error) {
	n, err := c.ED3KFile.WriteAt(p, off)
	c.n.Add(int64(n))
	return n, err
}

// claims are the roots named for a download, those found false left out.
func (e *Engine) claims(dl Downloads, w download.ED3KWant) []filehash.Digest {
	var roots []filehash.Digest
	for _, root := range w.Roots {
		roots = append(roots, root)
	}
	for _, root := range e.pairs.get(w.Hash, w.Size) {
		if !slices.Contains(roots, root) {
			roots = append(roots, root)
		}
	}
	return slices.DeleteFunc(roots, func(root filehash.Digest) bool { return dl.ED3KBadRoot(w.Hash, root) })
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// findRoots searches ed3k by the download's name for a file with its eD2K
// hash.
func (e *Engine) findRoots(ctx context.Context, w download.ED3KWant) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	hits, err := e.node.Search(ctx, searchText(w.Name))
	if err != nil {
		e.cfg.Debug("ed3k: looking for %s: %v", w.Name, err)
	}
	for _, hit := range hits {
		e.learn(hit)
	}
}

// learn remembers the pair of hashes a search result claims.
func (e *Engine) learn(f *wire.FileInfo) bool {
	if len(f.Ed2K) != 16 || len(f.Root) != 32 || f.Size > uint64(ed2k.MaxFileSize) || !ed2k.ValidSize(int64(f.Size)) {
		return false
	}
	e.pairs.add(ed2k.Hash(f.Ed2K), int64(f.Size), filehash.Digest(f.Root))
	return true
}

// searchText cuts a name to what a search takes: 255 bytes of whole words.
func searchText(s string) string {
	s = strings.ToValidUTF8(s, " ")
	if len(s) <= 255 {
		return s
	}
	s = cut(s, 255)
	if i := strings.LastIndexAny(s, " ._-"); i > 0 {
		s = s[:i]
	}
	return s
}

// Search searches ed3k for files that also have an eD2K hash, which is what
// MyMule can download.
func (e *Engine) Search(ctx context.Context, q server.Query, found func(server.Result)) error {
	var words, not []string
	for _, w := range strings.Fields(strings.ReplaceAll(q.Keywords, `"`, " ")) {
		switch {
		case len(w) > 1 && w[0] == '-':
			not = append(not, strings.ToLower(w[1:]))
		case w == "AND" || w == "-":
		default:
			words = append(words, w)
		}
	}
	hits, err := e.node.Search(ctx, searchText(strings.Join(words, " ")))
	for _, f := range hits {
		if !e.learn(f) {
			continue
		}
		r := server.Result{Hash: ed2k.Hash(f.Ed2K), Name: netutil.CleanText(f.Name, 1024), Size: f.Size, Type: server.FileTypeFor(f.Name), Sources: max(f.Sources, 1)}
		if r.Name == "" {
			continue
		}
		name := strings.ToLower(r.Name)
		if q.MinSize > 0 && r.Size < q.MinSize || q.MaxSize > 0 && r.Size > q.MaxSize ||
			q.Type != "" && r.Type != q.Type && !(r.Type == server.TypeProgram && (q.Type == server.TypeArchive || q.Type == server.TypeCDImage)) ||
			q.Extension != "" && !strings.HasSuffix(name, "."+strings.ToLower(strings.TrimPrefix(q.Extension, "."))) ||
			slices.ContainsFunc(not, func(w string) bool { return strings.Contains(name, w) }) {
			continue
		}
		found(r)
	}
	return err
}
