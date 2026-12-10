package main

import (
	"strconv"
	"strings"
)

// goPatch parses "go1.27.5" (or "go1.27", patch 0). ok is false for
// release candidates, betas and anything else that is not a final release.
func goPatch(v string) (major, minor, patch int, ok bool) {
	s := strings.TrimPrefix(v, "go")
	p := strings.Split(s, ".")
	if len(p) < 2 || len(p) > 3 {
		return 0, 0, 0, false
	}
	n := make([]int, 3)
	for i := range p {
		x, err := strconv.Atoi(p[i])
		if err != nil || x < 0 {
			return 0, 0, 0, false
		}
		n[i] = x
	}
	return n[0], n[1], n[2], true
}

type semver struct {
	n   [3]int
	pre string
}

func parseSemver(v string) (semver, bool) {
	s := strings.TrimPrefix(v, "v")
	s, _, _ = strings.Cut(s, "+")
	s, pre, _ := strings.Cut(s, "-")
	p := strings.Split(s, ".")
	if len(p) != 3 {
		return semver{}, false
	}
	var r semver
	r.pre = pre
	for i := range p {
		x, err := strconv.Atoi(p[i])
		if err != nil || x < 0 {
			return semver{}, false
		}
		r.n[i] = x
	}
	return r, true
}

// less orders semantic versions; a prerelease sorts before its release.
// Prerelease identifiers are compared as plain strings, which is enough to
// tell "newer than the locked version" for the tags quic-go publishes.
func (a semver) less(b semver) bool {
	for i := 0; i < 3; i++ {
		if a.n[i] != b.n[i] {
			return a.n[i] < b.n[i]
		}
	}
	if a.pre == b.pre || a.pre == "" {
		return false
	}
	if b.pre == "" {
		return true
	}
	return a.pre < b.pre
}
