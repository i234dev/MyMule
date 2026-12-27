package ed3knet

import (
	"bytes"
	"testing"
	"time"

	"mymule/ed3k/kad"
	"mymule/ed3k/node"
)

// The node list in the program is whole, signed by the key we trust, and
// names enough nodes.
func TestShippedNodes(t *testing.T) {
	nodes, err := kad.ReadNodeFile(bytes.NewReader(shippedNodes), nodesSigner(), "", time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) < 20 {
		t.Fatal("only", len(nodes), "nodes")
	}
	bad := bytes.Clone(shippedNodes)
	bad[len(bad)/2]++
	if _, err := kad.ReadNodeFile(bytes.NewReader(bad), nodesSigner(), "", time.Now(), 0); err == nil {
		t.Fatal("an altered list is taken")
	}
}

func TestDiscovery(t *testing.T) {
	for _, c := range []struct {
		cfg            Config
		seeds, sources bool
	}{
		{Config{}, false, false},
		{Config{FirstContacts: true}, true, false},
		{Config{FirstContacts: true, FetchNodes: true}, true, true},
		{Config{FirstContacts: true, FetchNodes: true, network: "test"}, false, false},
	} {
		c.cfg.Debug = t.Logf
		d := (&Engine{cfg: c.cfg}).discovery(node.Discovery{Cache: "x"})
		if (len(d.Seeds) > 0) != c.seeds || (len(d.Sources) > 0) != c.sources || d.Cache != "x" {
			t.Errorf("%+v: %d seeds, %d sources", c.cfg, len(d.Seeds), len(d.Sources))
		}
	}
}
