package kad

import (
	"net/netip"
	"testing"
	"time"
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
	tab.Activity(tab.entries[0].contact.Endpoint, now.Add(6*time.Minute))
	if tab.offline || len(tab.entries) != 4 {
		t.Fatal("lost table on reconnect")
	}
	for _, e := range tab.entries {
		if !e.failed.IsZero() || e.due.After(now.Add(11*time.Minute)) {
			t.Fatal(e)
		}
	}
}
