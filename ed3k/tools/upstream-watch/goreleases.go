package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
)

// ChangedFile is a file that differs between the locked Go commit and the
// newer release.
type ChangedFile struct {
	File   string `json:"file"`
	Status string `json:"status"`
	Copied string `json:"copied_path"` // the lock entry it falls under
}

// GoResult is the outcome of the Go release check.
type GoResult struct {
	Locked        string        `json:"locked"`
	LockedCommit  string        `json:"locked_commit"`
	Newer         []string      `json:"newer_releases"` // ascending
	Latest        string        `json:"latest,omitempty"`
	FilesCompared int           `json:"files_compared"`
	Truncated     bool          `json:"compare_truncated,omitempty"`
	Changed       []ChangedFile `json:"changed_copied_paths"`
}

// newerGoPatches returns, ascending, the stable releases of the same
// go1.MINOR series as locked whose patch number is greater, from the
// go.dev/dl JSON (a list of objects with "version" and "stable").
func newerGoPatches(dlJSON []byte, locked string) ([]string, error) {
	var rel []struct {
		Version string `json:"version"`
		Stable  bool   `json:"stable"`
	}
	if err := json.Unmarshal(dlJSON, &rel); err != nil {
		return nil, fmt.Errorf("go.dev/dl JSON: %w", err)
	}
	lmaj, lmin, lpat, ok := goPatch(locked)
	if !ok {
		return nil, fmt.Errorf("locked Go version %q is not a final release", locked)
	}
	type pv struct {
		patch int
		name  string
	}
	var found []pv
	for _, r := range rel {
		maj, min, pat, ok := goPatch(r.Version)
		if ok && r.Stable && maj == lmaj && min == lmin && pat > lpat {
			found = append(found, pv{pat, r.Version})
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].patch < found[j].patch })
	out := make([]string, len(found))
	for i, f := range found {
		out[i] = f.name
	}
	return out, nil
}

// changedCopied filters the file list of a GitHub compare response (one or
// more pages concatenated by the caller) down to the copied paths. A rename
// counts through both its old and new name.
func changedCopied(copied []string, files []compareFile) []ChangedFile {
	var out []ChangedFile
	for _, f := range files {
		for _, name := range []string{f.Filename, f.PreviousFilename} {
			if name == "" {
				continue
			}
			if c, ok := copiedPath(copied, name); ok {
				out = append(out, ChangedFile{File: name, Status: f.Status, Copied: c})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File < out[j].File })
	return out
}

type compareFile struct {
	Filename         string `json:"filename"`
	PreviousFilename string `json:"previous_filename"`
	Status           string `json:"status"`
}

type comparePage struct {
	Files []compareFile `json:"files"`
}

// githubCompareLimit is the most files the compare API returns in total;
// a result at the limit may be incomplete.
const githubCompareLimit = 300

func (c *Client) checkGo(ctx context.Context, lock *Lock) (*GoResult, error) {
	res := &GoResult{Locked: lock.Go.Version, LockedCommit: lock.Go.Commit, Changed: []ChangedFile{}}
	b, err := c.do(ctx, "GET", c.GoDLURL+"?mode=json&include=all", nil, false)
	if err != nil {
		return nil, err
	}
	res.Newer, err = newerGoPatches(b, lock.Go.Version)
	if err != nil {
		return nil, err
	}
	if len(res.Newer) == 0 {
		return res, nil
	}
	res.Latest = res.Newer[len(res.Newer)-1]
	var files []compareFile
	for page := 1; ; page++ {
		u := fmt.Sprintf("%s/repos/golang/go/compare/%s...%s?per_page=100&page=%d",
			c.GitHubAPI, lock.Go.Commit, url.PathEscape(res.Latest), page)
		b, err := c.do(ctx, "GET", u, nil, true)
		if err != nil {
			return res, err
		}
		var p comparePage
		if err := json.Unmarshal(b, &p); err != nil {
			return res, fmt.Errorf("GitHub compare JSON: %w", err)
		}
		files = append(files, p.Files...)
		if len(p.Files) < 100 || len(files) >= githubCompareLimit {
			break
		}
	}
	res.FilesCompared = len(files)
	res.Truncated = len(files) >= githubCompareLimit
	res.Changed = changedCopied(lock.Go.Copied, files)
	return res, nil
}
