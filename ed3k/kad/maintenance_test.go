package kad

import (
	"net/netip"
	"testing"
	"time"

	wire "mymule/ed3k/proto"
	"mymule/ed3k/transport"
)

func TestMaintenance(t *testing.T) {
	tab := NewTable(ID{}, false, true)
	now := time.Now()
	c := Contact{ID{1}, netip.MustParseAddrPort("127.0.0.1:42")}
	tab.insert(tableEntry{contact: c, due: now})
	tab.refresh[7] = now
	contacts, targets := tab.dueWork(now)
	if len(contacts) != 1 || len(targets) != 1 || bucketIndex(tab.self, targets[0]) != 7 {
		t.Fatal(contacts, targets)
	}
	tab.report(c, false, now)
	tab.report(c, false, now.Add(time.Minute))
	tab.report(c, false, now.Add(5*time.Minute))
	if len(tab.entries) != 1 {
		t.Fatal("dropped during silence")
	}
	tab.report(c, true, now.Add(6*time.Minute))
	tab.report(c, false, now.Add(7*time.Minute))
	tab.report(Contact{ID: ID{2}}, true, now.Add(8*time.Minute))
	tab.report(c, false, now.Add(12*time.Minute))
	if len(tab.entries) != 0 {
		t.Fatal("dead contact retained")
	}
	// Review K11: kept as a rejoin candidate (bootstrap.md §4.1).
	if dropped := tab.Dropped(); len(dropped) != 1 || dropped[0] != c {
		t.Fatal("dropped contact not remembered", dropped)
	}
}

func TestOfflineVoidsFailures(t *testing.T) {
	tab := NewTable(ID{}, false, false)
	now := time.Now()
	for i, ip := range []string{"1.1.1.1:42", "8.8.8.8:42", "8.8.4.4:42", "9.9.9.9:42"} {
		c := Contact{ID{byte(i + 1)}, netip.MustParseAddrPort(ip)}
		if !tab.insert(tableEntry{contact: c}) {
			t.Fatal("insert")
		}
		tab.report(c, false, now)
	}
	tab.dueWork(now.Add(2 * time.Minute))
	if !tab.offline {
		t.Fatal("offline not detected")
	}
	online := 0
	tab.OnOnline = func() {
		tab.mu.Lock() // called outside the table's lock
		tab.mu.Unlock()
		online++
	}
	tab.Activity(tab.entries[0].contact.Endpoint, now.Add(6*time.Minute))
	if tab.offline || len(tab.entries) != 4 {
		t.Fatal("lost table on reconnect")
	}
	tab.Activity(tab.entries[0].contact.Endpoint, now.Add(7*time.Minute))
	if online != 1 {
		t.Fatal("offline end hook called", online)
	}
	for _, e := range tab.entries {
		if !e.failed.IsZero() || e.due.After(now.Add(11*time.Minute)) {
			t.Fatal(e)
		}
	}
}

// Review K8: a bucket with no contact still gets its refresh lookup.
func TestEmptyBucketRefreshed(t *testing.T) {
	tab := NewTable(ID{}, false, true)
	now := time.Now()
	// One contact in bucket 7; buckets 0..6 and 8 are empty.
	tab.insert(tableEntry{contact: Contact{ID{1}, netip.MustParseAddrPort("127.0.0.1:42")}, due: now.Add(time.Hour)})
	for b := range tab.refresh {
		tab.refresh[b] = now.Add(time.Hour)
	}
	tab.refresh[3] = now
	if _, targets := tab.dueWork(now); len(targets) != 1 || bucketIndex(tab.self, targets[0]) != 3 {
		t.Fatal("empty bucket not refreshed", targets)
	}
	tab.refresh[8] = now
	if _, targets := tab.dueWork(now); len(targets) != 1 || bucketIndex(tab.self, targets[0]) != 8 {
		t.Fatal("bucket past the deepest not refreshed", targets)
	}
	tab.refresh[40] = now
	if _, targets := tab.dueWork(now); len(targets) != 0 {
		t.Fatal("refresh far past the occupied buckets", targets)
	}
}

func TestPeerConnectedIsNoFailedAttempt(t *testing.T) {
	tab := NewTable(ID{}, false, true)
	c := Contact{ID{1}, netip.MustParseAddrPort("127.0.0.1:42")}
	tab.insert(tableEntry{contact: c})
	tab.outcome(t.Context(), c, nil, transport.ErrPeerConnected, true)
	if !tab.entries[0].failed.IsZero() {
		t.Fatal("refused local dial counted as failed attempt")
	}
}

// Review K19: an answer on the contact's own inbound connection resets its
// failed attempts but does not verify it: its 60 min check stays due.
func TestInboundAnswerDoesNotVerify(t *testing.T) {
	tab := NewTable(ID{}, false, false)
	now := time.Now()
	c := Contact{ID{1}, netip.MustParseAddrPort("1.1.1.1:42")}
	if !tab.insert(tableEntry{contact: c, due: now}) {
		t.Fatal("insert")
	}
	tab.report(c, false, now)
	tab.outcome(t.Context(), c, &wire.KadAnswer{}, nil, false)
	if e := tab.entries[0]; !e.failed.IsZero() || e.due.After(now.Add(5*time.Minute)) {
		t.Fatal("inbound answer", e)
	}
	tab.outcome(t.Context(), c, &wire.KadAnswer{}, nil, true)
	if e := tab.entries[0]; e.due.Before(now.Add(time.Hour)) {
		t.Fatal("dialled answer did not verify", e)
	}
}
