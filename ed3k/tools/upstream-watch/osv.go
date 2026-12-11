package main

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// stdlibPackages are the Go standard library packages whose vulnerabilities
// matter here: crypto/tls and the internal packages copied into
// third_party/gen, plus what the shims delegate to. An entry ending in "/"
// matches the whole subtree.
var stdlibPackages = []string{
	"crypto/tls",
	"crypto/internal/fips140/",
	"internal/byteorder",
	"crypto/hkdf",
	"crypto/hmac",
	"crypto/sha256",
	"crypto/sha512",
	"crypto/aes",
	"crypto/cipher",
	"crypto/ed25519",
}

// Target is one component that is looked up in OSV.
type Target struct {
	Name    string `json:"name"`    // OSV package name ("stdlib" for Go itself)
	Label   string `json:"label"`   // for display
	Version string `json:"version"` // as locked; "" when unknown
	Source  string `json:"source"`  // where the version came from
	Filter  bool   `json:"-"`       // keep only entries for stdlibPackages
}

// Vuln is one advisory that affects a target.
type Vuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary"`
	Packages []string `json:"packages,omitempty"` // affected import paths
	Fixed    []string `json:"fixed_in,omitempty"`
	NoImport bool     `json:"no_package_data,omitempty"`
	Linkage  string   `json:"linkage,omitempty"` // relative to the current non-test ed3k build
}

// VulnResult is the outcome for one target.
type VulnResult struct {
	Target
	Unknown  bool   `json:"unknown_version,omitempty"`
	Vulns    []Vuln `json:"vulns"`
	Filtered int    `json:"filtered_out"` // stdlib advisories about other packages
}

// buildTargets lists what to look up. gomod may be "" (no go.mod found).
func buildTargets(lock *Lock, gomod string) []Target {
	xs := []string{"golang.org/x/crypto", "golang.org/x/net", "golang.org/x/sys"}
	gm := goModVersions(gomod, xs)
	t := []Target{
		{Name: "stdlib", Label: "Go stdlib (" + lock.Go.Version + ")",
			Version: strings.TrimPrefix(lock.Go.Version, "go"), Source: "UPSTREAM.lock go.version", Filter: true},
		{Name: "github.com/quic-go/quic-go", Label: "github.com/quic-go/quic-go",
			Version: lock.QuicGo.Version, Source: "UPSTREAM.lock quic-go.version"},
	}
	for _, m := range xs {
		x := Target{Name: m, Label: m}
		if v, ok := gm[m]; ok {
			x.Version, x.Source = v, "ed3k/go.mod"
		} else {
			x.Source = "not required by ed3k/go.mod"
		}
		t = append(t, x)
	}
	// Every dependency of the lock, and always the two the identity package
	// needs, so dropping one from the lock is reported rather than ignored.
	deps := []string{"filippo.io/edwards25519", "lukechampine.com/blake3"}
	for m := range lock.Dependencies {
		if !slices.Contains(deps, m) {
			deps = append(deps, m)
		}
	}
	slices.Sort(deps)
	for _, m := range deps {
		x := Target{Name: m, Label: m}
		if d, ok := lock.Dependencies[m]; ok && d.Version != "" {
			x.Version, x.Source = d.Version, "UPSTREAM.lock dependencies"
		} else {
			x.Source = "not in UPSTREAM.lock"
		}
		t = append(t, x)
	}
	return t
}

// osvVersion is the form OSV's Go ecosystem uses: no leading "v".
func osvVersion(v string) string { return strings.TrimPrefix(v, "v") }

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// osvEntry is the part of a full OSV record used here.
type osvEntry struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Aliases   []string `json:"aliases"`
	Withdrawn string   `json:"withdrawn"`
	Affected  []struct {
		Package osvPackage `json:"package"`
		Ranges  []struct {
			Events []struct {
				Introduced string `json:"introduced"`
				Fixed      string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific struct {
			Imports []struct {
				Path string `json:"path"`
			} `json:"imports"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

func pathWanted(p string) bool {
	for _, w := range stdlibPackages {
		if p == w || (strings.HasSuffix(w, "/") && strings.HasPrefix(p, w)) {
			return true
		}
	}
	return false
}

// vulnFor reduces a full OSV record to what matters for one target. ok is
// false when the record does not apply (withdrawn, or a stdlib advisory about
// a package that is not on the watch list). fixed lists the fixed versions of
// the affected ranges for this package, restricted to the series of the
// locked version when there is one.
func vulnFor(e osvEntry, t Target) (v Vuln, ok bool) {
	if e.Withdrawn != "" {
		return v, false
	}
	v = Vuln{ID: e.ID, Aliases: e.Aliases, Summary: e.Summary}
	series := ""
	if parts := strings.Split(t.Version, "."); len(parts) >= 2 {
		series = parts[0] + "." + parts[1]
	}
	seen := map[string]bool{}
	hadEntry, hadImports, missingImports := false, false, false
	var fixedAll []string
	for _, a := range e.Affected {
		if a.Package.Name != t.Name {
			continue
		}
		hadEntry = true
		missingImports = missingImports || len(a.EcosystemSpecific.Imports) == 0
		for _, im := range a.EcosystemSpecific.Imports {
			hadImports = true
			if (!t.Filter || pathWanted(im.Path)) && !seen[im.Path] {
				seen[im.Path] = true
				v.Packages = append(v.Packages, im.Path)
			}
		}
		for _, r := range a.Ranges {
			for _, ev := range r.Events {
				if ev.Fixed != "" {
					fixedAll = append(fixedAll, ev.Fixed)
				}
			}
		}
	}
	if !hadEntry {
		// The batch result said it affects the target; if the full record
		// disagrees keep it rather than hide something.
		v.NoImport = true
		return v, true
	}
	if t.Filter {
		if !hadImports {
			v.NoImport = true
		} else if len(v.Packages) == 0 {
			return v, false
		}
	} else {
		v.NoImport = missingImports
	}
	for _, f := range fixedAll {
		if series == "" || t.Name != "stdlib" || strings.HasPrefix(f, series+".") {
			v.Fixed = append(v.Fixed, f)
		}
	}
	if len(v.Fixed) == 0 {
		v.Fixed = fixedAll
	}
	sort.Strings(v.Packages)
	return v, true
}

// checkVulns queries OSV for every target with a known version.
func (c *Client) checkVulns(ctx context.Context, targets []Target) ([]VulnResult, error) {
	res := make([]VulnResult, len(targets))
	ids := make([][]string, len(targets))
	var idx []int
	var qs []osvQuery
	for i, t := range targets {
		res[i] = VulnResult{Target: t, Vulns: []Vuln{}}
		if t.Version == "" {
			res[i].Unknown = true
			continue
		}
		idx = append(idx, i)
		qs = append(qs, osvQuery{Package: osvPackage{t.Name, "Go"}, Version: osvVersion(t.Version)})
	}
	for len(qs) > 0 {
		body, _ := json.Marshal(map[string]any{"queries": qs})
		b, err := c.do(ctx, "POST", c.OSVAPI+"/v1/querybatch", body, false)
		if err != nil {
			return res, err
		}
		var br osvBatchResponse
		if err := json.Unmarshal(b, &br); err != nil {
			return res, fmt.Errorf("OSV querybatch JSON: %w", err)
		}
		if len(br.Results) != len(qs) {
			return res, fmt.Errorf("OSV querybatch: %d results for %d queries", len(br.Results), len(qs))
		}
		var nidx []int
		var nqs []osvQuery
		for k, r := range br.Results {
			for _, v := range r.Vulns {
				ids[idx[k]] = append(ids[idx[k]], v.ID)
			}
			if r.NextPageToken != "" {
				q := qs[k]
				q.PageToken = r.NextPageToken
				nidx, nqs = append(nidx, idx[k]), append(nqs, q)
			}
		}
		idx, qs = nidx, nqs
	}
	cache := map[string]*osvEntry{}
	for i, t := range targets {
		for _, id := range ids[i] {
			e, ok := cache[id]
			if !ok {
				b, err := c.do(ctx, "GET", c.OSVAPI+"/v1/vulns/"+id, nil, false)
				if err != nil {
					return res, err
				}
				e = new(osvEntry)
				if err := json.Unmarshal(b, e); err != nil {
					return res, fmt.Errorf("OSV record %s: %w", id, err)
				}
				cache[id] = e
			}
			v, keep := vulnFor(*e, t)
			if !keep {
				if e.Withdrawn == "" {
					res[i].Filtered++
				}
				continue
			}
			res[i].Vulns = append(res[i].Vulns, v)
		}
		res[i].Vulns = dedupeVulns(res[i].Vulns)
	}
	return res, nil
}

// dedupeVulns merges advisories that are aliases of each other (a GO-,
// GHSA- and CVE- record for the same issue), keeping the first ID.
func dedupeVulns(in []Vuln) []Vuln {
	sort.Slice(in, func(i, j int) bool {
		gi, gj := strings.HasPrefix(in[i].ID, "GO-"), strings.HasPrefix(in[j].ID, "GO-")
		if gi != gj {
			return gi // prefer the Go vulnerability database ID
		}
		return in[i].ID < in[j].ID
	})
	known := map[string]bool{}
	out := []Vuln{}
	for _, v := range in {
		dup := known[v.ID]
		for _, a := range v.Aliases {
			dup = dup || known[a]
		}
		if dup {
			continue
		}
		known[v.ID] = true
		for _, a := range v.Aliases {
			known[a] = true
		}
		out = append(out, v)
	}
	return out
}
