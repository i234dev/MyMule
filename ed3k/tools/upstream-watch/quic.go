package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
)

// Release is one newer quic-go release.
type Release struct {
	Tag        string `json:"tag"`
	Prerelease bool   `json:"prerelease,omitempty"`
	Published  string `json:"published_at,omitempty"`
	URL        string `json:"url,omitempty"`
}

// QuicResult is the outcome of the quic-go release check.
type QuicResult struct {
	Locked string    `json:"locked"`
	Newer  []Release `json:"newer_releases"` // ascending
}

// newerReleases picks, from a GitHub releases API page, the non-draft
// releases whose tag is a semantic version greater than locked.
func newerReleases(releasesJSON []byte, locked string) ([]Release, error) {
	lv, ok := parseSemver(locked)
	if !ok {
		return nil, fmt.Errorf("locked version %q is not a semantic version", locked)
	}
	var rel []struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
		Published  string `json:"published_at"`
		URL        string `json:"html_url"`
	}
	if err := json.Unmarshal(releasesJSON, &rel); err != nil {
		return nil, fmt.Errorf("GitHub releases JSON: %w", err)
	}
	type rv struct {
		v semver
		r Release
	}
	var found []rv
	for _, r := range rel {
		v, ok := parseSemver(r.Tag)
		if r.Draft || !ok || !lv.less(v) {
			continue
		}
		found = append(found, rv{v, Release{r.Tag, r.Prerelease, r.Published, r.URL}})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].v.less(found[j].v) })
	out := make([]Release, len(found))
	for i, f := range found {
		out[i] = f.r
	}
	return out, nil
}

func (c *Client) checkQuic(ctx context.Context, lock *Lock) (*QuicResult, error) {
	res := &QuicResult{Locked: lock.QuicGo.Version, Newer: []Release{}}
	// quic-go publishes far fewer than 100 releases between two locks; one
	// page of the newest 100 is enough.
	u := c.GitHubAPI + "/repos/quic-go/quic-go/releases?per_page=100"
	b, err := c.do(ctx, "GET", u, nil, true)
	if err != nil {
		return res, err
	}
	n, err := newerReleases(b, lock.QuicGo.Version)
	if err != nil {
		return res, err
	}
	res.Newer = n
	return res, nil
}
