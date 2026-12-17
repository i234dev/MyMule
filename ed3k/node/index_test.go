package node

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/kad"
	wire "mymule/ed3k/proto"
)

func sourcesAt(t *testing.T, n *Node, index kad.Contact, root filehash.Digest) int {
	t.Helper()
	a, err := n.index(t.Context(), index, &wire.KadRequest{Kind: wire.Kind_SOURCE, Target: root[:16], Search: &wire.Query{}})
	if err != nil {
		t.Fatal(err)
	}
	return len(a.Sources)
}

// Review K13: records go to one index node of the list, not to every one.
func TestAnnounceAtOneIndex(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, first := testNode(t, true)
	_, second := testNode(t, true)
	sender, _ := testNode(t, false)
	client, _ := testNode(t, false)
	sender.config.Indexes = []kad.Contact{first, second}
	root := filehash.Digest{3}
	if err := sender.Announce(ctx, root); err != nil {
		t.Fatal(err)
	}
	if sourcesAt(t, client, first, root) != 1 || sourcesAt(t, client, second, root) != 0 {
		t.Fatal("source not stored at exactly one index node")
	}
}

// Review K4: SOURCE records are held while every family is proven closed
// and no relay is held.
func TestUnreachableSourceHeld(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, index := testNode(t, true)
	sender, _ := testNode(t, false)
	client, _ := testNode(t, false)
	sender.config.Indexes = []kad.Contact{index}
	defer func(old func(*Node, bool, time.Time) (bool, bool)) { familyStatus = old }(familyStatus)
	closed := true
	familyStatus = func(_ *Node, v6 bool, _ time.Time) (bool, bool) { return !v6, closed }
	root := filehash.Digest{4}
	if err := sender.Announce(ctx, root); !errors.Is(err, ErrSourceHeld) || sourcesAt(t, client, index, root) != 0 {
		t.Fatal("unreachable source stored", err)
	}
	closed = false
	if err := sender.Announce(ctx, root); err != nil || sourcesAt(t, client, index, root) != 1 {
		t.Fatal("reachable source not stored", err)
	}
}

// Review K5: first re-store at once, then 10 min doubling up to 4 h, back to
// 10 min after 4 h without a change; a change in the wait is deferred.
func TestRestoreSchedule(t *testing.T) {
	var s restoreSchedule
	t0 := time.Now()
	s.change(t0)
	if !s.ready(t0) {
		t.Fatal("first re-store not at once")
	}
	s.done(t0)
	var waits []time.Duration
	at := t0
	for range 6 {
		s.change(at.Add(time.Second))
		next := s.next
		if s.ready(next.Add(-time.Second)) || !s.ready(next) {
			t.Fatal("change not deferred to the end of the wait")
		}
		waits = append(waits, next.Sub(at))
		s.done(next)
		at = next
	}
	want := []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute, 160 * time.Minute, 4 * time.Hour}
	if !slices.Equal(waits, want) {
		t.Fatal(waits)
	}
	s.change(at.Add(5 * time.Hour))
	if !s.ready(at.Add(5*time.Hour)) || s.wait != restoreMin {
		t.Fatal("not reset after 4 h without a change")
	}
}

// Review K14: the target comes from the longest word, the others go in all.
func TestSearchTerms(t *testing.T) {
	for _, test := range []struct {
		text, target string
		all          []string
	}{
		{"The Big Sleep", "sleep", []string{"the", "big"}},
		{"STRASSE final", "strasse", []string{"final"}},
		{"x of", "of", []string{"x"}},
		{"ab.mkv", "mkv", []string{"ab"}},
	} {
		target, all, ok := searchTerms(test.text)
		if !ok || target != test.target || !slices.Equal(all, test.all) {
			t.Fatalf("%q: %q %v", test.text, target, all)
		}
	}
	if _, _, ok := searchTerms("a b c"); ok {
		t.Fatal("search without a keyword")
	}
}

func TestKeywordExpirySwitch(t *testing.T) {
	if keywordExpiry(sevenDaySwitch.Add(-time.Second)) != 24*time.Hour || keywordExpiry(sevenDaySwitch) != 7*24*time.Hour {
		t.Fatal("7-day switch")
	}
}
