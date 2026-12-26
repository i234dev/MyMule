package node

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"mymule/ed3k/filehash"
	"mymule/ed3k/kad"
	"mymule/ed3k/transfer"
	"mymule/ed3k/transport"
)

// kadNetwork starts count open ROUTERs on loopback, no index node, and
// fills their routing tables from one another.
func kadNetwork(t *testing.T, ctx context.Context, count int) []kad.Contact {
	t.Helper()
	var nodes []*Node
	var contacts []kad.Contact
	for range count {
		n, c := openRouterAt(t, net.IPv4(127, 0, 0, 1))
		nodes = append(nodes, n)
		contacts = append(contacts, c)
	}
	// Each checks every other by an outbound dial, as §10.2 maintenance
	// would, which puts it in the table.
	for i, n := range nodes {
		for j, c := range contacts {
			if i != j {
				if _, err := n.Connect(transport.WithCheckDial(ctx), c); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for i, n := range nodes {
		if !n.kadRouter(false) {
			t.Fatal("open node without ROUTER", i)
		}
		if got := len(n.routing.Table(false).Closest(n.id, 64)); got < count-1 {
			t.Fatalf("router %d knows %d of %d", i, got, count-1)
		}
	}
	return contacts
}

// leafNode starts a node that only uses Kad and joins through seeds.
func leafNode(t *testing.T, ctx context.Context, cfg Config, seeds []kad.Contact) (*Node, kad.Contact) {
	t.Helper()
	cfg.Leaf = true
	n, c := testNodeAt(t, net.IPv4(127, 0, 0, 1), cfg)
	if _, err := n.Bootstrap(ctx, seeds); err != nil {
		t.Fatal(err)
	}
	if n.kadRouter(false) {
		t.Fatal("Leaf is a ROUTER")
	}
	return n, c
}

// Review 4 scope gap, §10.4: with ROUTERs and no index node at all, a
// publisher's file is found by a fresh node's Kad search, by name and by
// root, and downloaded from the publisher.
func TestKadPublishWithoutIndex(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	routers := kadNetwork(t, ctx, 6)
	publisher, _ := leafNode(t, ctx, Config{PublishNames: true}, routers)
	data := bytes.Repeat([]byte("kad publish "), 20000)
	var files []*transfer.SharedFile
	var roots []filehash.Digest
	for i := range 3 {
		file, err := transfer.IndexFile(bytes.NewReader(append(data, byte(i))), int64(len(data)+1), fmt.Sprintf("Película número%d final.mkv", i))
		if err != nil {
			t.Fatal(err)
		}
		publisher.Share(file)
		files = append(files, file)
		roots = append(roots, file.Root())
	}
	defer func(old time.Duration) { publishSpread = old }(publishSpread)
	publishSpread = 0
	start := time.Now()
	p := newKadPublisher(publisher, roots, func(err error) { t.Log(err) }, start)
	p.step(ctx)
	for _, target := range p.families[0].targets {
		if target.stored.IsZero() || target.due.Sub(start) < sourceRenew-time.Minute || target.due.Sub(start) > sourceRenew+time.Minute {
			t.Fatalf("SOURCE target %x stored %v, next %v", target.id, target.stored, target.due.Sub(start))
		}
	}
	for _, target := range p.families[1].targets {
		if !target.stored.IsZero() {
			t.Fatal("stored in a family without contacts")
		}
	}
	if p.names.len() == 0 {
		t.Fatal("no keyword records")
	}
	for k, r := range p.names.all {
		at := r.at
		// 7 days, stored again 2 h before expires (§10.3).
		if d := at.Sub(start); d < keywordExpiry-keywordRenewal-time.Minute || d > keywordExpiry-keywordRenewal+time.Minute {
			t.Fatalf("keyword %q next store in %v", k.word, d)
		}
	}

	client, _ := leafNode(t, ctx, Config{}, routers[:1])
	hits, err := client.Search(ctx, "PELÍCULA número1")
	if err != nil || len(hits) != 1 || filehash.Digest(hits[0].Root) != files[1].Root() {
		t.Fatal("search by name:", hits, err)
	}
	sources, err := client.Sources(ctx, files[1].Root())
	if err != nil || len(sources) == 0 || sources[0].ID != publisher.id {
		t.Fatal("search by root:", sources, err)
	}
	var got bytes.Buffer
	if err := client.Download(ctx, sources[0], files[1].Root(), files[1].Size(), &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), append(data, 1)) {
		t.Fatal("downloaded file differs")
	}
}

// §10.4 step 1: without persisted store times the first stores are spread
// (review P3: few of them over less than 4 h); persisted ones keep their deadlines, those of targets not stored yet
// included (review router 4), and only a file new since then is stored at
// once. §10.4 Deadline: a store no node answered is tried again after 10
// min.
func TestKadPublishTiming(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	router, contact := openRouterAt(t, net.IPv4(127, 0, 0, 1))
	path := filepath.Join(t.TempDir(), "publish.dat")
	publisher, _ := leafNode(t, ctx, Config{PublishPath: path}, []kad.Contact{contact})
	var roots []filehash.Digest
	for i := range 4 {
		file, err := transfer.IndexFile(bytes.NewReader([]byte{byte(i)}), 1, fmt.Sprintf("f%d", i))
		if err != nil {
			t.Fatal(err)
		}
		publisher.Share(file)
		roots = append(roots, file.Root())
	}
	now := time.Now()
	p := newKadPublisher(publisher, roots[:3], nil, now)
	var dues []time.Duration
	for _, target := range p.families[0].targets {
		dues = append(dues, target.due.Sub(now))
	}
	if dues[0] != 0 || dues[1] != publishGap || dues[2] != 2*publishGap {
		t.Fatal("first deadlines", dues)
	}
	want := make(map[filehash.Digest]time.Time)
	stored := now.Add(-time.Hour)
	for _, target := range p.families[0].targets {
		want[target.root] = target.due.Truncate(time.Second)
		if target.root == roots[1] {
			target.stored, target.due = stored, stored.Add(sourceRenew)
			want[target.root] = target.due.Truncate(time.Second)
		}
	}
	p.dirty = true
	p.save()
	later := time.Now()
	p = newKadPublisher(publisher, roots, nil, later)
	want[roots[3]] = later // a file new since the state was saved: at once
	for _, target := range p.families[0].targets {
		if !target.due.Equal(want[target.root]) {
			t.Fatalf("%x due %v, want %v", target.id, target.due.Sub(now), want[target.root].Sub(now))
		}
	}
	// The only ROUTER is gone: no node answers, again in 10 min.
	router.Close()
	p.families[1].targets = nil
	for _, target := range p.families[0].targets {
		if target.root != roots[3] {
			target.due = later.Add(time.Hour)
		}
	}
	before := time.Now()
	p.step(ctx)
	after := time.Now()
	for _, target := range p.families[0].targets {
		if target.root == roots[3] && !target.due.Before(before.Add(storeRetry)) && !target.due.After(after.Add(storeRetry)) {
			return
		}
	}
	t.Fatal("unanswered store not retried after 10 min")
}

// §10.4 Own address changed: SOURCE records out with the old Peer are
// stored again at once, stored less than 2 h ago included; a target never
// stored keeps its deadline. The wait for the next re-store runs from the
// end of this one (review router 9).
func TestKadPublishRestore(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	routers := kadNetwork(t, ctx, 2)
	n, _ := leafNode(t, ctx, Config{}, routers)
	var roots []filehash.Digest
	for i := range 2 {
		file, err := transfer.IndexFile(bytes.NewReader([]byte{byte(i)}), 1, fmt.Sprintf("r%d", i))
		if err != nil {
			t.Fatal(err)
		}
		n.Share(file)
		roots = append(roots, file.Root())
	}
	now := time.Now()
	p := newKadPublisher(n, roots, nil, now)
	p.families[1].targets = nil
	fam := p.families[0]
	fam.targets[0].stored, fam.targets[0].due = now.Add(-time.Minute), now.Add(sourceRenew)
	fam.targets[1].due = now.Add(time.Hour)
	p.restore.change(now)
	p.step(ctx)
	p.dispatch(ctx, time.Now()) // sees the re-store ended
	re := fam.targets[0]
	// The never stored target is not re-stored; a batch may have taken it.
	other := fam.targets[1]
	// A coarse clock may not have moved since now; it was stored a minute before.
	if re.stored.Before(now) || re.restore || other.stored.IsZero() && !other.due.Equal(now.Add(time.Hour)) {
		t.Fatal("re-store after an own address change", re.stored.Sub(now), fam.targets[1].due.Sub(now))
	}
	if p.restore.running || p.restore.next.Before(re.stored.Add(restoreMin)) {
		t.Fatal("next re-store waits from", p.restore.next.Add(-restoreMin).Sub(re.stored), "before the end of this one")
	}
}
