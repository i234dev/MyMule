// Command upstream-watch reports whether the upstream code behind the ed3k
// module needs attention: newer Go patch releases (and whether they touch the
// paths copied into third_party/gen), newer quic-go releases, and known
// vulnerabilities in everything that is copied, shimmed or depended upon.
//
// It only reads: it never modifies a file and never updates anything. Whether
// and how to take an update (regenerating third_party/gen with
// tools/upstream-sync) is always a human decision.
//
// Usage, from the ed3k directory:
//
//	go run ./tools/upstream-watch [-lock UPSTREAM.lock] [-gomod go.mod] [-json]
//
// Exit status: 0 nothing needs attention, 1 something does (including a check
// that could not be completed), 2 bad usage or an unreadable lock.
// GITHUB_TOKEN, if set, is sent to api.github.com only.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Report is the complete result, also the -json output.
type Report struct {
	Generated string       `json:"generated"`
	Attention bool         `json:"needs_attention"`
	Reasons   []string     `json:"reasons"`
	Errors    []string     `json:"errors"`
	Go        *GoResult    `json:"go"`
	QuicGo    *QuicResult  `json:"quic_go"`
	Vulns     []VulnResult `json:"vulnerabilities"`
	Note      string       `json:"note"`
}

const govulncheckNote = "govulncheck cannot see this: the code copied into third_party/gen " +
	"is compiled as part of module mymule/ed3k, so it carries no Go-version or module " +
	"identity that a vulnerability scan could match against an advisory (crypto/tls " +
	"copied from go1.27.5 looks like our own code). This explicit check looks the " +
	"locked upstream versions up in OSV instead."

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, defaultClient(os.Getenv("GITHUB_TOKEN"))))
}

func run(args []string, stdout, stderr io.Writer, c *Client) int {
	fs := flag.NewFlagSet("upstream-watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lockPath := fs.String("lock", "UPSTREAM.lock", "path of UPSTREAM.lock")
	gomodPath := fs.String("gomod", "", "path of ed3k/go.mod (default: next to the lock)")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	lock, err := readLock(*lockPath)
	if err != nil {
		fmt.Fprintln(stderr, "upstream-watch:", err)
		return 2
	}
	if *gomodPath == "" {
		*gomodPath = filepath.Join(filepath.Dir(*lockPath), "go.mod")
	}
	gomod := ""
	if b, err := os.ReadFile(*gomodPath); err == nil {
		gomod = string(b)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rep := collect(ctx, c, lock, gomod)
	annotateXAdvisories(ctx, rep, filepath.Dir(*gomodPath))
	rep.Generated = time.Now().UTC().Format(time.RFC3339)

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(rep)
	} else {
		writeText(stdout, rep)
	}
	if rep.Attention {
		return 1
	}
	return 0
}

// collect runs every check; a failing check is recorded and makes the report
// need attention, the other checks still run.
func collect(ctx context.Context, c *Client, lock *Lock, gomod string) *Report {
	rep := &Report{Reasons: []string{}, Errors: []string{}, Note: govulncheckNote}
	fail := func(what string, err error) {
		rep.Errors = append(rep.Errors, what+": "+err.Error())
	}

	g, err := c.checkGo(ctx, lock)
	if err != nil {
		fail("Go release check", err)
	}
	rep.Go = g
	if g != nil {
		if len(g.Newer) > 0 {
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("newer Go patch release(s) than %s: %s", g.Locked, strings.Join(g.Newer, ", ")))
		}
		if len(g.Changed) > 0 {
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("%s changed %d file(s) in copied paths (see below)", g.Latest, len(g.Changed)))
		}
		if g.Truncated {
			rep.Reasons = append(rep.Reasons, "GitHub compare hit its 300-file limit: the list of changed copied files may be incomplete")
		}
	}

	q, err := c.checkQuic(ctx, lock)
	if err != nil {
		fail("quic-go release check", err)
	}
	rep.QuicGo = q
	if q != nil && len(q.Newer) > 0 {
		tags := make([]string, len(q.Newer))
		for i, r := range q.Newer {
			tags[i] = r.Tag
		}
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("newer quic-go release(s) than %s: %s", q.Locked, strings.Join(tags, ", ")))
	}

	v, err := c.checkVulns(ctx, buildTargets(lock, gomod))
	if err != nil {
		fail("OSV vulnerability check", err)
	}
	rep.Vulns = v
	if rep.Vulns == nil {
		rep.Vulns = []VulnResult{}
	}
	for _, r := range v {
		switch {
		case r.Unknown:
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("%s: version unknown (%s), vulnerabilities not checked", r.Name, r.Source))
		case len(r.Vulns) > 0:
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("%s %s: %d known vulnerabilit%s", r.Name, r.Version, len(r.Vulns), plural(len(r.Vulns), "y", "ies")))
		}
	}
	for _, e := range rep.Errors {
		rep.Reasons = append(rep.Reasons, "check failed: "+e)
	}
	rep.Attention = len(rep.Reasons) > 0
	return rep
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// annotateXAdvisories classifies advisories without changing their severity
// or the watch's exit status. Failure to resolve the build leaves the linkage
// unknown and is reported alongside the advisories.
func annotateXAdvisories(ctx context.Context, r *Report, moduleDir string) {
	var advisories []*Vuln
	for i := range r.Vulns {
		result := &r.Vulns[i]
		if !strings.HasPrefix(result.Name, "golang.org/x/") {
			continue
		}
		for j := range result.Vulns {
			advisories = append(advisories, &result.Vulns[j])
		}
	}
	if len(advisories) == 0 {
		return
	}
	cmd := exec.CommandContext(ctx, "go", "list", "-mod=readonly", "-deps", "-f", "{{.ImportPath}}", "./...")
	cmd.Dir = moduleDir
	cmd.Env = append(cmd.Environ(), "GOWORK=off", "CGO_ENABLED=0")
	out, err := cmd.Output()
	var linked map[string]bool
	if err != nil {
		msg := fmt.Sprintf("ed3k dependency listing: %v", err)
		if exit, ok := err.(*exec.ExitError); ok && len(exit.Stderr) > 0 {
			msg += ": " + strings.TrimSpace(string(exit.Stderr))
		}
		r.Errors = append(r.Errors, msg)
		r.Reasons = append(r.Reasons, "check failed: "+msg)
	} else {
		linked = make(map[string]bool)
		for _, path := range strings.Fields(string(out)) {
			linked[path] = true
		}
	}
	for _, advisory := range advisories {
		advisory.Linkage = packageLinkage(*advisory, linked)
	}
}

func packageLinkage(v Vuln, linked map[string]bool) string {
	for _, path := range v.Packages {
		if linked[path] {
			return "linked"
		}
	}
	if linked == nil || v.NoImport || len(v.Packages) == 0 {
		return "unknown"
	}
	return "not linked"
}

func writeText(w io.Writer, r *Report) {
	p := func(f string, a ...any) { fmt.Fprintf(w, f+"\n", a...) }
	p("ed3k upstream watch (%s)", r.Generated)
	p("Read-only: nothing is modified or updated; updates are a manual decision.")
	p("")
	if r.Go != nil {
		g := r.Go
		p("== Go ==")
		p("locked: %s (commit %s)", g.Locked, g.LockedCommit)
		if len(g.Newer) == 0 {
			p("no newer patch release in this series")
		} else {
			p("newer patch releases: %s", strings.Join(g.Newer, ", "))
			p("compared locked commit with %s: %d file(s) changed in total", g.Latest, g.FilesCompared)
			if len(g.Changed) == 0 {
				p("no copied path changed")
			}
			for _, f := range g.Changed {
				p("  CHANGED %-9s %s  (copied path %s)", f.Status, f.File, f.Copied)
			}
		}
		p("")
	}
	if r.QuicGo != nil {
		p("== quic-go ==")
		p("locked: %s", r.QuicGo.Locked)
		if len(r.QuicGo.Newer) == 0 {
			p("no newer release")
		}
		for _, n := range r.QuicGo.Newer {
			pre := ""
			if n.Prerelease {
				pre = " (prerelease)"
			}
			p("  newer: %s%s  %s  %s", n.Tag, pre, strings.TrimSuffix(n.Published, "T00:00:00Z"), n.URL)
		}
		p("")
	}
	p("== Vulnerabilities (OSV) ==")
	p("%s", wrap(r.Note, 78))
	p("Go stdlib advisories are kept only if they concern: %s.", strings.Join(stdlibPackages, ", "))
	p("")
	for _, v := range r.Vulns {
		switch {
		case v.Unknown:
			p("%-30s UNKNOWN version (%s) - not checked", v.Name, v.Source)
		case len(v.Vulns) == 0:
			extra := ""
			if v.Filtered > 0 {
				extra = fmt.Sprintf(" (%d stdlib advisor%s about other packages ignored)", v.Filtered, plural(v.Filtered, "y", "ies"))
			}
			p("%-30s %-10s none%s", v.Name, v.Version, extra)
		default:
			p("%-30s %-10s %d advisor%s", v.Name, v.Version, len(v.Vulns), plural(len(v.Vulns), "y", "ies"))
			for _, a := range v.Vulns {
				p("  %s %s", a.ID, strings.Join(a.Aliases, " "))
				p("    %s", a.Summary)
				if len(a.Packages) > 0 {
					p("    packages: %s", strings.Join(a.Packages, ", "))
				}
				if a.NoImport {
					p("    (advisory has missing package data)")
				}
				if a.Linkage != "" {
					p("    linkage: %s (current pure-Go build, without tests)", a.Linkage)
				}
				if len(a.Fixed) > 0 {
					p("    fixed in: %s", strings.Join(a.Fixed, ", "))
				}
			}
			if v.Filtered > 0 {
				p("  (%d more stdlib advisor%s about other packages ignored)", v.Filtered, plural(v.Filtered, "y", "ies"))
			}
		}
	}
	p("")
	for _, e := range r.Errors {
		p("ERROR %s", e)
	}
	if r.Attention {
		p("RESULT: needs attention")
		for _, s := range r.Reasons {
			p("  - %s", s)
		}
	} else {
		p("RESULT: nothing needs attention")
	}
}

func wrap(s string, width int) string {
	var out, line []string
	n := 0
	for _, w := range strings.Fields(s) {
		if n+len(w)+1 > width && len(line) > 0 {
			out = append(out, strings.Join(line, " "))
			line, n = nil, 0
		}
		line = append(line, w)
		n += len(w) + 1
	}
	return strings.Join(append(out, strings.Join(line, " ")), "\n")
}
