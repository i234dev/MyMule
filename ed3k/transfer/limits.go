package transfer

import (
	"net/netip"
	"sync"
	"time"

	"mymule/ed3k/internal/endpoint"
)

func addressGroups(ip netip.Addr) (netip.Prefix, netip.Prefix) {
	host, site := 32, 24
	if ip.Is6() {
		host, site = 64, 48
	}
	return netip.PrefixFrom(ip, host).Masked(), netip.PrefixFrom(ip, site).Masked()
}

func (u *Uploader) queueAddressAllowed(address netip.Addr) bool {
	if u.named && endpoint.Private(address) {
		return true
	}
	host, site := addressGroups(address)
	perHost, perSite := 0, 0
	for _, entry := range u.waiting {
		if host.Contains(entry.address) {
			perHost++
		}
		if site.Contains(entry.address) {
			perSite++
		}
	}
	return perHost < 16 && perSite < 64
}

type usage struct {
	since  time.Time
	values uint64
}

type hashBudget struct {
	mu             sync.Mutex
	byFile         map[uploadID]usage
	byHost, bySite map[netip.Prefix]usage
	total          usage
	pruneAfter     time.Time
}

// charge counts cvs values served (proof values count nowhere, §12.4). When
// a limit refuses, it returns the seconds until the request would fit.
func (b *hashBudget) charge(id uploadID, addr netip.Addr, total, values uint64, named bool, now time.Time) (bool, uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.byFile == nil {
		b.byFile = make(map[uploadID]usage)
		b.byHost, b.bySite = make(map[netip.Prefix]usage), make(map[netip.Prefix]usage)
	}
	if !now.Before(b.pruneAfter) {
		pruneUsage(b.byFile, now, 24*time.Hour)
		pruneUsage(b.byHost, now, time.Minute)
		pruneUsage(b.bySite, now, time.Minute)
		b.pruneAfter = now.Add(time.Minute)
	}
	var retry time.Duration
	refuse := func(u usage, window time.Duration) {
		retry = max(retry, u.since.Add(window).Sub(now))
	}
	f, ok := addUsage(b.byFile[id], values, total*2, now, 24*time.Hour)
	if !ok {
		refuse(f, 24*time.Hour)
	}
	// The global cap admits at least one full request per minute.
	g, globalOK := addUsage(b.total, values, globalHashCap, now, time.Minute)
	if !globalOK {
		refuse(g, time.Minute)
	}
	if len(b.byFile) >= 8192 && b.byFile[id].since.IsZero() {
		ok = false
		retry = max(retry, time.Minute)
	}
	var h, s usage
	var host, site netip.Prefix
	exempt := named && endpoint.Private(addr)
	if !exempt {
		host, site = addressGroups(addr)
		var hostOK, siteOK bool
		h, hostOK = addUsage(b.byHost[host], values, 64000, now, time.Minute)
		s, siteOK = addUsage(b.bySite[site], values, 256000, now, time.Minute)
		if !hostOK {
			refuse(h, time.Minute)
		}
		if !siteOK {
			refuse(s, time.Minute)
		}
		if len(b.byHost) >= 8192 && b.byHost[host].since.IsZero() ||
			len(b.bySite) >= 8192 && b.bySite[site].since.IsZero() {
			hostOK = false
			retry = max(retry, time.Minute)
		}
		ok = ok && hostOK && siteOK
	}
	if !ok || !globalOK {
		return false, uint32((retry + time.Second - 1) / time.Second)
	}
	if !exempt {
		b.byHost[host], b.bySite[site] = h, s
	}
	b.byFile[id], b.total = f, g
	return true, 0
}

// globalHashCap is the local cap on values served per minute, all node IDs
// and files together; at least 32,000 (§12.4).
const globalHashCap = 512000

func addUsage(u usage, n, max uint64, now time.Time, window time.Duration) (usage, bool) {
	if u.since.IsZero() || now.Sub(u.since) >= window {
		u = usage{since: now}
	}
	if n > max || u.values > max-n {
		return u, false
	}
	u.values += n
	return u, true
}

func pruneUsage[K comparable](table map[K]usage, now time.Time, window time.Duration) {
	for key, u := range table {
		if now.Sub(u.since) >= window {
			delete(table, key)
		}
	}
}
