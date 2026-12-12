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

func (b *hashBudget) charge(id uploadID, addr netip.Addr, total, values uint64, named bool, now time.Time) bool {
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
	f, ok := addUsage(b.byFile[id], values, total*2, now, 24*time.Hour)
	g, globalOK := addUsage(b.total, values, 512000, now, time.Minute)
	if !ok || !globalOK || len(b.byFile) >= 8192 && b.byFile[id].since.IsZero() {
		return false
	}
	if !(named && endpoint.Private(addr)) {
		host, site := addressGroups(addr)
		h, hostOK := addUsage(b.byHost[host], values, 64000, now, time.Minute)
		s, siteOK := addUsage(b.bySite[site], values, 256000, now, time.Minute)
		if !hostOK || !siteOK || len(b.byHost) >= 8192 && b.byHost[host].since.IsZero() ||
			len(b.bySite) >= 8192 && b.bySite[site].since.IsZero() {
			return false
		}
		b.byHost[host], b.bySite[site] = h, s
	}
	b.byFile[id], b.total = f, g
	return true
}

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
