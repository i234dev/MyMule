package ed3knet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/transfer"

	"mymule/internal/ed2k"
	"mymule/internal/fsutil"
	"mymule/internal/share"
)

// Sharing the library on ed3k. A file's BLAKE3 hash tree takes reading all
// of it, once: its root and block values (32 B per 256 KiB) are then kept in
// trees/, under its eD2K hash and size, so a file that changed is another.

type sharedFile struct {
	root filehash.Digest
	name string
}

// Timing, variables for tests.
var (
	shareEvery = 10 * time.Second // how often the library is looked at
	shareDelay = 15 * time.Second // before the first time: it is being scanned
)

// libraryFile reads a shared file by its hash, wherever it is now.
type libraryFile struct {
	lib  *share.Library
	hash ed2k.Hash
}

func (f libraryFile) ReadAt(p []byte, off int64) (int, error) {
	file := f.lib.Get(f.hash)
	if file == nil || file.Partial() {
		return 0, share.ErrNotAvailable
	}
	return file.ReadAt(p, off)
}

func (e *Engine) runShares(ctx context.Context) {
	if !sleep(ctx, shareDelay) {
		return
	}
	version, pruned := -1, false
	advertised := make(chan struct{})
	var started time.Time
	defer func() {
		if !started.IsZero() {
			<-advertised
		}
	}()
	failed := map[ed2k.Hash]time.Time{} // files that could not be read
	var todo []share.File
	for {
		if v := e.cfg.Library.Version(); v != version || e.resync.Swap(false) {
			version = v
			todo = e.syncShares()
		}
		if started.IsZero() {
			started = time.Now()
			roots := e.roots()
			go func() {
				defer close(advertised)
				e.node.Advertise(ctx, roots, func(err error) { e.cfg.Debug("ed3k: publishing: %v", err) })
			}()
		}
		// One file at a time, then the library is looked at again: it may
		// have changed, and new files are first.
		var next share.File
		left := 0
		for _, f := range todo {
			if e.isShared(f.FileHash()) || time.Since(failed[f.FileHash()]) < time.Hour {
				continue
			}
			if left++; next == nil {
				next = f
			}
		}
		e.setHashing(next, left)
		// The library's own hashing goes first: eD2K needs it.
		if next == nil || e.cfg.Library.Status().Hashing != "" {
			if next == nil && !pruned && time.Since(started) > time.Hour {
				pruned = true
				e.pruneTrees()
			}
			if !sleep(ctx, shareEvery) {
				return
			}
			continue
		}
		if err := e.index(ctx, next); ctx.Err() != nil {
			return
		} else if err != nil {
			failed[next.FileHash()] = time.Now()
			e.cfg.Debug("ed3k: cannot share %s: %v", next.FileName(), err)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (e *Engine) setHashing(f share.File, left int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hashing, e.toHash = "", left
	if f != nil {
		e.hashing = f.FileName()
	}
}

func (e *Engine) isShared(h ed2k.Hash) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.shared[h] != nil
}

func (e *Engine) roots() []filehash.Digest {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []filehash.Digest
	for _, s := range e.shared {
		out = append(out, s.root)
	}
	return out
}

// syncShares takes the files gone from the library off ed3k, shares those
// whose tree is kept, and returns the ones to be read.
func (e *Engine) syncShares() []share.File {
	files := map[ed2k.Hash]share.File{}
	for _, f := range e.cfg.Library.List() {
		if !f.Partial() && f.FileSize() > 0 {
			files[f.FileHash()] = f
		}
	}
	e.mu.Lock()
	var gone []filehash.Digest
	for h, s := range e.shared {
		if f := files[h]; f == nil || shareName(f) != s.name {
			gone = append(gone, s.root)
			delete(e.shared, h)
		}
	}
	e.mu.Unlock()
	for _, root := range gone {
		e.node.RemoveShare(root)
	}
	var todo []share.File
	for h, f := range files {
		if e.isShared(h) {
			continue
		}
		root, err := readRoot(e.treePath(f), uint64(f.FileSize()))
		if err == nil {
			err = e.share(f, root)
		}
		if err != nil {
			todo = append(todo, f)
		}
	}
	return todo
}

// shareName is the name a file is published under: ed3k takes 255 bytes.
func shareName(f share.File) string {
	return cut(strings.ToValidUTF8(f.FileName(), "_"), 255)
}

func (e *Engine) share(f share.File, root filehash.Digest) error {
	path, size, h := e.treePath(f), uint64(f.FileSize()), f.FileHash()
	reader := libraryFile{e.cfg.Library, h}
	shared, err := transfer.OpenShared(reader, root, size, shareName(f), h, func() (*filehash.Tree, error) {
		t, err := e.trees.get(root, size, func() (*filehash.Tree, error) { return readTree(path, reader, root, size) })
		if errors.Is(err, errTree) {
			e.unshare(h, root) // read again for a new tree
		}
		return t, err
	})
	if err != nil {
		return err
	}
	e.node.AddShare(shared)
	e.mu.Lock()
	e.shared[h] = &sharedFile{root: root, name: shareName(f)}
	e.mu.Unlock()
	return nil
}

// unshare takes a file off ed3k until the next look at the library.
func (e *Engine) unshare(h ed2k.Hash, root filehash.Digest) {
	e.mu.Lock()
	s := e.shared[h]
	mine := s != nil && s.root == root
	if mine {
		delete(e.shared, h)
	}
	e.mu.Unlock()
	if mine {
		e.resync.Store(true)
		go e.node.RemoveShare(root) // the caller serves it now
	}
}

// index reads a file for its hash tree, keeps it and shares the file.
func (e *Engine) index(ctx context.Context, f share.File) error {
	h := f.FileHash()
	indexed, err := transfer.IndexFile(&gentle{ctx: ctx, r: libraryFile{e.cfg.Library, h}}, f.FileSize(), shareName(f))
	if err != nil {
		return err
	}
	if ed2k.Hash(indexed.ED2K()) != h {
		return errors.New("it changed while it was read")
	}
	if err := writeTree(e.treePath(f), indexed.Tree()); err != nil {
		return err
	}
	if err := e.share(f, indexed.Root()); err != nil {
		return err
	}
	e.cfg.Debug("ed3k: shared %s", f.FileName())
	return nil
}

// gentle reads a file at about half the disk's speed, so that reading a whole
// library for ed3k leaves the disk to everything else.
type gentle struct {
	ctx  context.Context
	r    io.ReaderAt
	owed time.Duration
}

func (g *gentle) ReadAt(p []byte, off int64) (int, error) {
	if g.ctx.Err() != nil {
		return 0, g.ctx.Err()
	}
	start := time.Now()
	n, err := g.r.ReadAt(p, off)
	if g.owed += time.Since(start); g.owed > 50*time.Millisecond {
		sleep(g.ctx, min(g.owed, time.Second))
		g.owed = 0
	}
	return n, err
}

// ---- kept trees ----

// A tree file: treeMagic, the root (32 B), the size (8 B, big-endian), then
// the block values; none for a file of one block, which is read again.
const treeMagic = "MMb3tr01"

const treeHeader = len(treeMagic) + 32 + 8

// keepTrees is how long the tree of a file no longer shared is kept: a disk
// may only be away for a while.
const keepTrees = 90 * 24 * time.Hour

func (e *Engine) pruneTrees() {
	used := map[string]bool{}
	for _, f := range e.cfg.Library.List() {
		used[filepath.Base(e.treePath(f))] = true
	}
	dir := filepath.Join(e.cfg.Dir, "trees")
	entries, _ := os.ReadDir(dir)
	for _, d := range entries {
		if info, err := d.Info(); err == nil && !used[d.Name()] && info.Mode().IsRegular() && time.Since(info.ModTime()) > keepTrees {
			os.Remove(filepath.Join(dir, d.Name()))
		}
	}
}

var errTree = errors.New("ed3k: damaged hash tree file")

func (e *Engine) treePath(f share.File) string {
	return filepath.Join(e.cfg.Dir, "trees", fmt.Sprintf("%s-%d", strings.ToLower(f.FileHash().String()), f.FileSize()))
}

func writeTree(path string, t *filehash.Tree) error {
	root := t.Root()
	b := append([]byte(treeMagic), root[:]...)
	b = binary.BigEndian.AppendUint64(b, t.Size())
	if t.Size() > filehash.BlockSize {
		b = t.AppendLeaves(b)
	}
	return fsutil.WriteFile(path, b, 0o600)
}

// readRoot reads the root of a kept tree, whose file must be as long as the
// tree of a file of this size.
func readRoot(path string, size uint64) (root filehash.Digest, err error) {
	f, err := os.Open(path)
	if err != nil {
		return root, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return root, err
	}
	head := make([]byte, treeHeader)
	if _, err := io.ReadFull(f, head); err != nil {
		return root, err
	}
	want := int64(treeHeader)
	if size > filehash.BlockSize {
		want += 32 * int64((size+filehash.BlockSize-1)/filehash.BlockSize)
	}
	if string(head[:len(treeMagic)]) != treeMagic || binary.BigEndian.Uint64(head[len(treeMagic)+32:]) != size || st.Size() != want {
		return root, errTree
	}
	return filehash.Digest(head[len(treeMagic) : len(treeMagic)+32]), nil
}

func readTree(path string, file io.ReaderAt, root filehash.Digest, size uint64) (*filehash.Tree, error) {
	if size <= filehash.BlockSize {
		return filehash.Build(io.NewSectionReader(file, 0, int64(size)), size)
	}
	b, err := os.ReadFile(path)
	if err == nil && len(b) >= treeHeader {
		if t, err := filehash.LoadTree(root, size, b[treeHeader:]); err == nil {
			return t, nil
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	os.Remove(path)
	return nil, errTree
}

// A treeCache keeps the trees of the files being uploaded, up to maxTreeBytes.
type treeCache struct {
	mu    sync.Mutex
	trees []*cachedTree // the last used at the end
}

type cachedTree struct {
	root  filehash.Digest
	bytes int64
	ready chan struct{} // closed once loaded
	tree  *filehash.Tree
	err   error
}

const maxTreeBytes = 48 << 20

// treeBytes is the memory a file's tree takes: twice its block values.
func treeBytes(size uint64) int64 { return 64 * int64(size/filehash.BlockSize+1) }

// get returns the tree of root, loaded once however many ask for it, and
// without holding up those who want another.
func (c *treeCache) get(root filehash.Digest, size uint64, load func() (*filehash.Tree, error)) (*filehash.Tree, error) {
	c.mu.Lock()
	for i, t := range c.trees {
		if t.root == root {
			copy(c.trees[i:], c.trees[i+1:])
			c.trees[len(c.trees)-1] = t
			c.mu.Unlock()
			<-t.ready
			return t.tree, t.err
		}
	}
	t := &cachedTree{root: root, bytes: treeBytes(size), ready: make(chan struct{})}
	c.trees = append(c.trees, t)
	total := int64(0)
	for i := len(c.trees) - 1; i >= 0; i-- {
		if total += c.trees[i].bytes; total > maxTreeBytes && i < len(c.trees)-1 {
			c.trees = append([]*cachedTree(nil), c.trees[i+1:]...)
			break
		}
	}
	c.mu.Unlock()
	t.tree, t.err = load()
	close(t.ready)
	if t.err != nil {
		c.mu.Lock()
		for i, have := range c.trees {
			if have == t {
				c.trees = append(c.trees[:i:i], c.trees[i+1:]...)
				break
			}
		}
		c.mu.Unlock()
	}
	return t.tree, t.err
}
