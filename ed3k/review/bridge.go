// Package review connects an isolated ed3k node to a local MyMule daemon.
// It is not imported by the classic application.
package review

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/kad"
	"mymule/ed3k/link"
	"mymule/ed3k/node"
	"mymule/ed3k/transfer"
)

type legacyReader struct {
	ctx      context.Context
	url, key string
	size     uint64
	client   *http.Client
}

func (l *legacyReader) ReadAt(p []byte, off int64) (int, error) {
	req, err := http.NewRequestWithContext(l.ctx, "GET", l.url, nil)
	if err != nil {
		return 0, err
	}
	end := off + int64(len(p)) - 1
	req.Header.Set("X-Api-Key", l.key)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", off, end))
	res, err := l.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != 206 || res.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", off, end, l.size) {
		return 0, io.EOF
	}
	return io.ReadFull(res.Body, p)
}

type Config struct {
	Directory string
	Token     string
	MyMule    netip.AddrPort
	APIKey    string
	Named     bool
	MaxSize   uint64
}

type Bridge struct {
	cfg     Config
	node    *node.Node
	client  *http.Client
	mu      sync.Mutex
	running map[string]context.CancelFunc
	// resumeFile is the node's Resume; tests replace it.
	resumeFile func(context.Context, []kad.Contact, filehash.Digest, uint64, transfer.Storage, io.ReaderAt) error
}

func New(n *node.Node, c Config) (*Bridge, error) {
	if n == nil || len(c.Token) < 24 || c.Token == c.APIKey || c.Directory == "" || c.MaxSize == 0 || c.MaxSize > 1<<44 {
		return nil, errors.New("invalid local review settings")
	}
	if c.APIKey != "" && (!c.MyMule.Addr().IsLoopback() || c.MyMule.Port() == 0) {
		return nil, errors.New("MyMule must be on loopback")
	}
	if err := os.MkdirAll(c.Directory, 0700); err != nil {
		return nil, err
	}
	client := &http.Client{Transport: &http.Transport{DisableCompression: true, IdleConnTimeout: time.Minute}, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Bridge{cfg: c, node: n, client: client, running: make(map[string]context.CancelFunc), resumeFile: n.Resume}, nil
}

type Request struct {
	File    string   `json:"file"`
	Sources []string `json:"sources"`
	Hybrid  bool     `json:"hybrid"`
}

type Result struct {
	Path          string `json:"path"`
	ED2K          string `json:"ed2k"`
	AliasMismatch bool   `json:"aliasMismatch"`
}

// Fetch only writes digest-derived names in a private staging directory.
// A completed file is linked atomically without replacing an existing file.
func (b *Bridge) Fetch(ctx context.Context, r Request) (Result, error) {
	f, err := link.ParseFile(r.File)
	if err != nil || f.Size > b.cfg.MaxSize || len(r.Sources) > 16 {
		return Result{}, link.ErrLink
	}
	var sources []kad.Contact
	for _, s := range r.Sources {
		cs, e := link.ParseNode(s, b.cfg.Named)
		if e != nil {
			return Result{}, e
		}
		sources = append(sources, cs...)
	}
	id := hex.EncodeToString(f.Root[:])
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	b.mu.Lock()
	if len(b.running) >= 4 || b.running[id] != nil {
		b.mu.Unlock()
		return Result{}, errors.New("download already running or limit reached")
	}
	b.running[id] = cancel
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.running, id); b.mu.Unlock() }()
	var legacy io.ReaderAt
	if r.Hybrid {
		if f.ED2K == nil || b.cfg.APIKey == "" {
			return Result{}, errors.New("hybrid mode requires alias and local API")
		}
		legacy = &legacyReader{ctx, "http://" + b.cfg.MyMule.String() + "/api/v1/downloads/" + hex.EncodeToString(f.ED2K[:]) + "/stream", b.cfg.APIKey, f.Size, b.client}
	}
	final := filepath.Join(b.cfg.Directory, id)
	if _, err := os.Lstat(final); err == nil {
		return Result{}, os.ErrExist
	} else if !os.IsNotExist(err) {
		return Result{}, err
	}
	part := fmt.Sprintf("%s-%d.part", final, f.Size)
	if st, err := os.Lstat(part); err == nil && !st.Mode().IsRegular() {
		return Result{}, os.ErrInvalid
	}
	dst, err := os.OpenFile(part, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return Result{}, err
	}
	defer dst.Close()
	if err = dst.Truncate(int64(f.Size)); err != nil {
		return Result{}, err
	}
	if err = b.resume(ctx, sources, f, dst, legacy); err != nil {
		return Result{}, err
	}
	if err = dst.Sync(); err != nil {
		return Result{}, err
	}
	checked, err := transfer.IndexFile(dst, int64(f.Size), id)
	if err != nil {
		return Result{}, err
	}
	if checked.Root() != f.Root {
		return Result{}, transfer.ErrIncomplete
	}
	if err = dst.Close(); err != nil {
		return Result{}, err
	}
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	if err = os.Link(part, final); err != nil {
		return Result{}, err
	}
	alias := checked.ED2K()
	result := Result{id, hex.EncodeToString(alias[:]), f.ED2K != nil && *f.ED2K != alias}
	return result, os.Remove(part)
}

// keptWait and keptRounds bound how long Fetch waits for sources kept by a
// dial limit (ip-diversity.md §2.5) before it answers: a retry due within
// keptWait is waited for, at most keptRounds times; a later one is left to
// the client, which posts the download again from retryAt on. The staging
// file keeps what was verified (review D1 item 1).
var (
	keptWait   = 2 * time.Minute
	keptRounds = 3
)

func (b *Bridge) resume(ctx context.Context, sources []kad.Contact, f link.File, dst *os.File, legacy io.ReaderAt) error {
	for round := 0; ; round++ {
		err := b.resumeFile(ctx, sources, f.Root, f.Size, dst, legacy)
		var kept *node.SourcesKeptError
		if !errors.As(err, &kept) || round+1 >= keptRounds || time.Until(kept.Retry) > keptWait {
			return err
		}
		timer := time.NewTimer(max(time.Until(kept.Retry), 0))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (b *Bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	addr, err := netip.ParseAddrPort(r.Host)
	if err != nil || !addr.Addr().IsLoopback() || r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://"+r.Host {
		http.Error(w, "local only", 403)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, page)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/app.css" {
		w.Header().Set("Content-Type", "text/css")
		io.WriteString(w, styles)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/app.js" {
		w.Header().Set("Content-Type", "text/javascript")
		io.WriteString(w, script)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+b.cfg.Token)) != 1 {
		http.Error(w, "unauthorized", 401)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/search":
		b.search(w, r)

	case r.Method == "GET" && r.URL.Path == "/api/downloads":
		b.mu.Lock()
		ids := make([]string, 0, len(b.running))
		for id := range b.running {
			ids = append(ids, id)
		}
		b.mu.Unlock()
		json.NewEncoder(w).Encode(ids)
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/api/downloads/"):
		b.mu.Lock()
		cancel := b.running[strings.TrimPrefix(r.URL.Path, "/api/downloads/")]
		b.mu.Unlock()
		if cancel == nil {
			w.WriteHeader(404)
			return
		}
		cancel()
		w.WriteHeader(204)
	case r.Method == "POST" && r.URL.Path == "/api/downloads":
		var request Request
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&request) != nil || dec.Decode(new(any)) != io.EOF {
			w.WriteHeader(400)
			return
		}
		result, err := b.Fetch(r.Context(), request)
		if err != nil {
			w.WriteHeader(422)
			answer := map[string]string{"error": err.Error()}
			if kept := (*node.SourcesKeptError)(nil); errors.As(err, &kept) {
				answer["retryAt"] = kept.Retry.UTC().Format(time.RFC3339)
			}
			json.NewEncoder(w).Encode(answer)
			return
		}
		json.NewEncoder(w).Encode(result)
	default:
		w.WriteHeader(404)
	}
}
