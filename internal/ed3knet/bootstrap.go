package ed3knet

import (
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"encoding/base32"
	"strings"
	"time"

	"mymule/ed3k/kad"
	"mymule/ed3k/node"
)

// First contact: where a node that knows no other finds some
// (extensions/bootstrap.md of the ed3k specification).

// shippedNodes is a list of nodes signed by the eMuleQt project, as published at
// nodesURL when this version was made. Refresh it for each release:
//
//	curl -o internal/ed3knet/nodes.ed3knod https://emule-qt.org/pub/nodes.ed3knod
//
//go:embed nodes.ed3knod
var shippedNodes []byte

// The public source of node lists, run by the eMuleQt project (§3.1 there), and
// the key its lists are signed with.
const (
	nodesURL = "https://emule-qt.org/pub/nodes.ed3knod"
	nodesKey = "davfofchnzlgiiosx4wofu7zdxhaquqqzmwrk5g6v3tz4bgrnn2a"
)

func nodesSigner() ed25519.PublicKey {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(nodesKey))
	if err != nil {
		panic(err) // a constant, checked by the tests
	}
	return key
}

// discovery fills in the first contacts: the list in the program, which asks
// nobody, and, only when fewer than ten nodes come of it, the current one.
func (e *Engine) discovery(d node.Discovery) node.Discovery {
	if !e.cfg.FirstContacts || e.cfg.network != "" {
		return d
	}
	seeds, err := kad.ReadNodeFile(bytes.NewReader(shippedNodes), nodesSigner(), "", time.Now(), 0)
	if err != nil {
		e.cfg.Debug("ed3k: the node list in the program: %v", err)
	}
	d.Seeds = seeds
	if e.cfg.FetchNodes {
		d.Sources = []node.SeedSource{{URL: nodesURL, Key: nodesSigner()}}
	}
	return d
}
