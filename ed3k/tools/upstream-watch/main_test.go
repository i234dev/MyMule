package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testLock() *Lock {
	l := &Lock{}
	l.Go.Version = "go1.27.5"
	l.Go.Commit = "f5502b774a978526436e7e00b1ddcdd37467d183"
	l.Go.Copied = []string{
		"src/crypto/tls",
		"src/crypto/internal/fips140/tls13/tls13.go",
		"src/crypto/internal/fips140/tls12/tls12.go",
		"src/internal/byteorder/byteorder.go",
		"src/crypto/internal/fips140deps/byteorder/byteorder.go",
	}
	l.QuicGo.Version = "v0.64.1"
	l.Dependencies = map[string]struct {
		Version string `json:"version"`
	}{
		"filippo.io/edwards25519": {Version: "v1.2.0"},
		"lukechampine.com/blake3": {Version: "v1.5.3"},
	}
	return l
}

func TestRealLockParses(t *testing.T) {
	l, err := readLock("../../UPSTREAM.lock")
	if err != nil {
		t.Fatal(err)
	}
	if l.Go.Version == "" || len(l.Go.Copied) != 5 || l.QuicGo.Version == "" ||
		l.Dependencies["filippo.io/edwards25519"].Version == "" || l.Dependencies["lukechampine.com/blake3"].Version == "" {
		t.Fatalf("incomplete lock: %+v", l)
	}
}

func TestNewerGoPatches(t *testing.T) {
	got, err := newerGoPatches(fixture(t, "go-dl.json"), "go1.27.5")
	if err != nil {
		t.Fatal(err)
	}
	// rc, other series and the older patches are excluded; ascending order.
	if want := []string{"go1.27.6", "go1.27.7"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	got, _ = newerGoPatches(fixture(t, "go-dl.json"), "go1.27.7")
	if len(got) != 0 {
		t.Fatalf("nothing newer than 1.27.7, got %v", got)
	}
	// go1.27 is patch 0
	got, _ = newerGoPatches(fixture(t, "go-dl.json"), "go1.27")
	if len(got) != 4 {
		t.Fatalf("got %v", got)
	}
	if _, err := newerGoPatches(fixture(t, "go-dl.json"), "go1.27rc1"); err == nil {
		t.Fatal("rc lock must be rejected")
	}
}

func TestChangedCopied(t *testing.T) {
	var p comparePage
	if err := json.Unmarshal(fixture(t, "compare-page1.json"), &p); err != nil {
		t.Fatal(err)
	}
	got := changedCopied(testLock().Go.Copied, p.Files)
	var names []string
	for _, c := range got {
		names = append(names, c.File)
	}
	want := []string{
		"src/crypto/internal/fips140/tls13/tls13.go", // exact file entry
		"src/crypto/tls/handshake_server_tls13.go",
		"src/crypto/tls/newfile_test.go",
		"src/crypto/tls/testdata/Client-TLSv13-HelloRetryRequest",
		"src/internal/byteorder/byteorder.go",
	}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("got\n%v\nwant\n%v", names, want)
	}
	// A rename counts through its old name too.
	r := changedCopied(testLock().Go.Copied, []compareFile{{Filename: "src/internal/byteorder/moved.go", PreviousFilename: "src/internal/byteorder/byteorder.go", Status: "renamed"}})
	if len(r) != 1 || r[0].File != "src/internal/byteorder/byteorder.go" {
		t.Fatalf("rename away from a copied file: %+v", r)
	}
	// Not copied: tls13_test.go (only tls13.go is listed), tls12/other.go,
	// crypto/tlsfoo (prefix must respect the path separator), net/http, VERSION.
}

func TestNewerReleases(t *testing.T) {
	got, err := newerReleases(fixture(t, "quic-releases.json"), "v0.64.1")
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, r := range got {
		tags = append(tags, r.Tag)
	}
	// ascending; the draft v0.99.0 is skipped; the prerelease is flagged.
	if want := []string{"v0.65.0", "v0.66.0", "v0.66.1-rc1"}; !reflect.DeepEqual(tags, want) {
		t.Fatalf("got %v want %v", tags, want)
	}
	if !got[2].Prerelease || got[0].Prerelease {
		t.Fatalf("prerelease flags wrong: %+v", got)
	}
	got, _ = newerReleases(fixture(t, "quic-releases.json"), "v0.66.1")
	if len(got) != 0 {
		// v0.66.1-rc1 sorts before v0.66.1
		t.Fatalf("got %+v", got)
	}
	if _, err := newerReleases([]byte(`[]`), "garbage"); err == nil {
		t.Fatal("bad locked version must fail")
	}
}

func TestSemverOrder(t *testing.T) {
	order := []string{"v0.9.0", "v0.10.0", "v1.0.0-rc1", "v1.0.0-rc2", "v1.0.0", "v1.0.1"}
	for i := range order {
		for j := range order {
			a, _ := parseSemver(order[i])
			b, _ := parseSemver(order[j])
			if a.less(b) != (i < j) {
				t.Errorf("%s < %s: got %v", order[i], order[j], a.less(b))
			}
		}
	}
}

func TestGoModVersions(t *testing.T) {
	got := goModVersions(string(fixture(t, "go.mod.sample")),
		[]string{"golang.org/x/crypto", "golang.org/x/net", "golang.org/x/sys", "golang.org/x/text"})
	want := map[string]string{"golang.org/x/crypto": "v0.31.0", "golang.org/x/net": "v0.20.0", "golang.org/x/sys": "v0.30.0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := goModVersions("module x\n\ngo 1.27.5\n", []string{"golang.org/x/net"}); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestBuildTargetsUnknown(t *testing.T) {
	ts := buildTargets(testLock(), "module x\n")
	byName := map[string]Target{}
	for _, x := range ts {
		byName[x.Name] = x
	}
	if len(ts) != 7 {
		t.Fatalf("want 7 targets, got %d", len(ts))
	}
	for _, n := range []string{"golang.org/x/crypto", "golang.org/x/net", "golang.org/x/sys"} {
		if byName[n].Version != "" {
			t.Errorf("%s should be unknown", n)
		}
	}
	if byName["stdlib"].Version != "1.27.5" || !byName["stdlib"].Filter || byName["github.com/quic-go/quic-go"].Version != "v0.64.1" ||
		byName["lukechampine.com/blake3"].Version != "v1.5.3" {
		t.Fatalf("targets: %+v", ts)
	}
}

func TestVulnForFilter(t *testing.T) {
	load := func(id string) osvEntry {
		var e osvEntry
		if err := json.Unmarshal(fixture(t, "osv/"+id+".json"), &e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	std := Target{Name: "stdlib", Version: "1.27.5", Filter: true}
	if v, ok := vulnFor(load("GO-2025-4008"), std); !ok || !reflect.DeepEqual(v.Packages, []string{"crypto/tls"}) {
		t.Fatalf("crypto/tls advisory must be kept: %+v %v", v, ok)
	}
	if _, ok := vulnFor(load("GO-2025-3447"), std); ok {
		t.Fatal("crypto/internal/nistec is not on the watch list")
	}
	if _, ok := vulnFor(load("GO-2025-3503"), std); ok {
		t.Fatal("net/http advisory must be filtered out")
	}
	// The same record for x/net is not filtered by package and reports its own fixed version.
	v, ok := vulnFor(load("GO-2025-3503"), Target{Name: "golang.org/x/net", Version: "v0.20.0"})
	if !ok || !reflect.DeepEqual(v.Fixed, []string{"0.36.0"}) ||
		!slices.Equal(v.Packages, []string{"golang.org/x/net/http/httpproxy", "golang.org/x/net/proxy"}) {
		t.Fatalf("x/net: %+v %v", v, ok)
	}
	// fixed versions of the stdlib are limited to the locked series when there are several.
	e := load("GO-2026-4337")
	v, _ = vulnFor(e, Target{Name: "stdlib", Version: "1.24.1", Filter: true})
	for _, f := range v.Fixed {
		if !strings.HasPrefix(f, "1.24.") {
			t.Errorf("fixed %q outside series 1.24", f)
		}
	}
	// withdrawn records are skipped; stdlib records without package data are kept and marked.
	w := osvEntry{ID: "X", Withdrawn: "2025-01-01T00:00:00Z"}
	if _, ok := vulnFor(w, std); ok {
		t.Fatal("withdrawn must be skipped")
	}
	var np osvEntry
	if err := json.Unmarshal([]byte(`{"id":"GO-1","affected":[{"package":{"name":"stdlib","ecosystem":"Go"}}]}`), &np); err != nil {
		t.Fatal(err)
	}
	if v, ok := vulnFor(np, std); !ok || !v.NoImport {
		t.Fatalf("no package data must be kept and flagged: %+v %v", v, ok)
	}
}

func TestPathWanted(t *testing.T) {
	for p, want := range map[string]bool{
		"crypto/tls":                   true,
		"crypto/tls/internal/x":        false, // only the exact package crypto/tls
		"crypto/internal/fips140/hmac": true,
		"crypto/internal/fips140":      false,
		"crypto/x509":                  false,
		"internal/byteorder":           true,
		"crypto/ed25519":               true,
		"crypto/sha3":                  false,
	} {
		if pathWanted(p) != want {
			t.Errorf("pathWanted(%q) = %v", p, !want)
		}
	}
}

func TestDedupeVulns(t *testing.T) {
	in := []Vuln{
		{ID: "GHSA-aaaa", Aliases: []string{"CVE-1", "GO-2025-1"}},
		{ID: "GO-2025-1", Aliases: []string{"CVE-1"}},
		{ID: "GO-2025-2"},
	}
	got := dedupeVulns(in)
	if len(got) != 2 || got[0].ID != "GO-2025-1" || got[1].ID != "GO-2025-2" {
		t.Fatalf("got %+v", got)
	}
}

// fakeServer serves the recorded responses for all three services.
type fakeServer struct {
	*httptest.Server
	mu          sync.Mutex
	ghAuth      []string
	osvAuth     []string
	osvVersions map[string][]string
	goNewer     bool
}

func newFakeServer(t *testing.T, goNewer bool) *fakeServer {
	f := &fakeServer{osvVersions: map[string][]string{}, goNewer: goNewer}
	mux := http.NewServeMux()
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		if !goNewer {
			w.Write([]byte(`[{"version":"go1.27.5","stable":true}]`))
			return
		}
		w.Write(fixture(t, "go-dl.json"))
	})
	mux.HandleFunc("/gh/repos/golang/go/compare/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.ghAuth = append(f.ghAuth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		if !strings.Contains(r.URL.Path, "f5502b774a978526436e7e00b1ddcdd37467d183...go1.27.7") {
			http.Error(w, "unexpected compare "+r.URL.Path, 404)
			return
		}
		w.Write(fixture(t, "compare-page1.json"))
	})
	mux.HandleFunc("/gh/repos/quic-go/quic-go/releases", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.ghAuth = append(f.ghAuth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		w.Write(fixture(t, "quic-releases.json"))
	})
	mux.HandleFunc("/osv/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.osvAuth = append(f.osvAuth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		var req struct {
			Queries []osvQuery `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		results := []json.RawMessage{}
		for _, q := range req.Queries {
			f.mu.Lock()
			f.osvVersions[q.Package.Name] = append(f.osvVersions[q.Package.Name], q.Version)
			f.mu.Unlock()
			name := strings.ReplaceAll(q.Package.Name, "/", "_")
			if q.PageToken != "" {
				name += "." + q.PageToken
			}
			b, err := os.ReadFile(filepath.Join("testdata", "osv", "batch-"+name+".json"))
			if err != nil {
				b = []byte(`{}`)
			}
			results = append(results, b)
		}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("/osv/v1/vulns/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/osv/v1/vulns/")
		b, err := os.ReadFile(filepath.Join("testdata", "osv", id+".json"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeServer) client(token string) *Client {
	return &Client{HTTP: f.Client(), GoDLURL: f.URL + "/dl/", GitHubAPI: f.URL + "/gh", OSVAPI: f.URL + "/osv", GitHubToken: token}
}

func TestCollectEndToEnd(t *testing.T) {
	f := newFakeServer(t, true)
	gomod := "module mymule/ed3k\n\nrequire golang.org/x/net v0.20.0\n"
	rep := collect(context.Background(), f.client("secret"), testLock(), gomod)

	if !rep.Attention || len(rep.Errors) != 0 {
		t.Fatalf("attention=%v errors=%v", rep.Attention, rep.Errors)
	}
	if rep.Go.Latest != "go1.27.7" || len(rep.Go.Changed) != 5 {
		t.Fatalf("go: %+v", rep.Go)
	}
	if len(rep.QuicGo.Newer) != 3 {
		t.Fatalf("quic: %+v", rep.QuicGo)
	}
	byName := map[string]VulnResult{}
	for _, v := range rep.Vulns {
		byName[v.Name] = v
	}
	std := byName["stdlib"]
	if len(std.Vulns) != 2 || std.Vulns[0].ID != "GO-2025-4008" || std.Vulns[1].ID != "GO-2026-4337" || std.Filtered != 2 {
		t.Fatalf("stdlib (paging + filter): %+v", std)
	}
	if v := byName["golang.org/x/net"]; len(v.Vulns) != 1 || v.Version != "v0.20.0" {
		t.Fatalf("x/net: %+v", v)
	}
	for _, n := range []string{"golang.org/x/crypto", "golang.org/x/sys"} {
		if !byName[n].Unknown {
			t.Errorf("%s should be unknown", n)
		}
	}
	if got := f.osvVersions["stdlib"]; len(got) == 0 || got[0] != "1.27.5" {
		t.Errorf("stdlib version sent to OSV: %v", got)
	}
	if got := f.osvVersions["github.com/quic-go/quic-go"]; len(got) != 1 || got[0] != "0.64.1" {
		t.Errorf("quic-go version sent to OSV: %v", got)
	}
	// The token goes to GitHub only.
	for _, a := range f.ghAuth {
		if a != "Bearer secret" {
			t.Errorf("GitHub request auth %q", a)
		}
	}
	for _, a := range f.osvAuth {
		if a != "" {
			t.Errorf("token leaked to OSV: %q", a)
		}
	}

	var out bytes.Buffer
	writeText(&out, rep)
	for _, want := range []string{"CHANGED", "src/crypto/tls/handshake_server_tls13.go", "go1.27.6, go1.27.7",
		"GO-2025-4008", "govulncheck cannot see this", "RESULT: needs attention", "UNKNOWN version"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("text report lacks %q:\n%s", want, out.String())
		}
	}
	b, err := json.Marshal(rep)
	if err != nil || !json.Valid(b) {
		t.Fatalf("json: %v", err)
	}
}

func TestCollectClean(t *testing.T) {
	f := newFakeServer(t, false)
	l := testLock()
	l.QuicGo.Version = "v0.66.1" // newer than everything in the fixture except the rc
	gomod := "require (\n golang.org/x/crypto v0.31.0\n golang.org/x/net v0.99.0\n golang.org/x/sys v0.30.0\n)\n"
	rep := collect(context.Background(), f.client(""), l, gomod)
	// stdlib still has fixture vulns, so not clean, but the Go and quic checks are.
	if len(rep.Go.Newer) != 0 || len(rep.QuicGo.Newer) != 0 {
		t.Fatalf("go %+v quic %+v", rep.Go, rep.QuicGo)
	}
	for _, v := range rep.Vulns {
		if v.Unknown {
			t.Errorf("%s unexpectedly unknown", v.Name)
		}
	}
}

func TestCheckFailureNeedsAttention(t *testing.T) {
	c := &Client{HTTP: http.DefaultClient, GoDLURL: "http://127.0.0.1:1/dl/", GitHubAPI: "http://127.0.0.1:1", OSVAPI: "http://127.0.0.1:1"}
	rep := collect(context.Background(), c, testLock(), "")
	if !rep.Attention || len(rep.Errors) != 3 {
		t.Fatalf("attention=%v errors=%v", rep.Attention, rep.Errors)
	}
}

func TestRunExitStatusAndJSON(t *testing.T) {
	f := newFakeServer(t, true)
	var out, errb bytes.Buffer
	code := run([]string{"-json", "-lock", "../../UPSTREAM.lock"}, &out, &errb, f.client(""))
	// The real lock locks go1.27.5, so the fixture (newer 1.27.6/7, changed copied files) needs attention.
	if code != 1 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	var rep Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("json output: %v\n%s", err, out.String())
	}
	if !rep.Attention || rep.Note == "" {
		t.Fatalf("%+v", rep)
	}
	if code := run([]string{"-lock", "testdata/nope.lock"}, &out, &errb, f.client("")); code != 2 {
		t.Fatalf("missing lock: exit %d", code)
	}
}

func TestPackageLinkage(t *testing.T) {
	linked := map[string]bool{"golang.org/x/net/ipv4": true}
	for _, tt := range []struct {
		name string
		vuln Vuln
		deps map[string]bool
		want string
	}{
		{"linked", Vuln{Packages: []string{"golang.org/x/net/ipv4"}}, linked, "linked"},
		{"not linked", Vuln{Packages: []string{"golang.org/x/net/http2"}}, linked, "not linked"},
		{"no package data", Vuln{NoImport: true}, linked, "unknown"},
		{"incomplete package data", Vuln{NoImport: true, Packages: []string{"golang.org/x/net/http2"}}, linked, "unknown"},
		{"listing failed", Vuln{Packages: []string{"golang.org/x/net/http2"}}, nil, "unknown"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := packageLinkage(tt.vuln, tt.deps); got != tt.want {
				t.Errorf("linkage = %q, want %q", got, tt.want)
			}
		})
	}
}
