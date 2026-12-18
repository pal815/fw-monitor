package monitor

import (
	"strings"
	"sync"
	"time"
)

const (
	dnsCacheTTL = 30 * time.Minute
	dnsCacheCap = 10000
)

type domainPriority uint8

const (
	prioPTR domainPriority = 1
	prioExact domainPriority = 2
)

type dnsCacheEntry struct {
	domain    string
	priority  domainPriority
	expiresAt time.Time
}

// DNSCache stores IP-to-domain mappings with priority tiers (exact DNS/SNI > Reverse DNS PTR).
type DNSCache struct {
	mu      sync.RWMutex
	entries map[string]dnsCacheEntry
}

// NewDNSCache creates an initialized DNSCache.
func NewDNSCache() *DNSCache {
	return &DNSCache{
		entries: make(map[string]dnsCacheEntry),
	}
}

// Put records an exact domain mapping for ip at timestamp now.
func (c *DNSCache) Put(ip string, domain string, now time.Time) {
	c.PutExact(ip, domain, now)
}

// PutExact records an exact DNS/SNI/Host domain mapping, overwriting any PTR fallback.
func (c *DNSCache) PutExact(ip string, domain string, now time.Time) {
	domain = strings.TrimSpace(strings.TrimSuffix(domain, "."))
	if ip == "" || domain == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	c.evictIfFullLocked(now)
	c.entries[ip] = dnsCacheEntry{
		domain:    domain,
		priority:  prioExact,
		expiresAt: now.Add(dnsCacheTTL),
	}
}

// PutPTR records a reverse-DNS (PTR) fallback hostname unless an exact mapping already exists.
func (c *DNSCache) PutPTR(ip string, host string, now time.Time) {
	host = strings.TrimSpace(strings.TrimSuffix(host, "."))
	if ip == "" || host == "" {
		return
	}
	formatted := "PTR: " + host

	c.mu.Lock()
	defer c.mu.Unlock()

	if cur, ok := c.entries[ip]; ok && !now.After(cur.expiresAt) && cur.priority >= prioExact {
		return
	}
	c.evictIfFullLocked(now)
	c.entries[ip] = dnsCacheEntry{
		domain:    formatted,
		priority:  prioPTR,
		expiresAt: now.Add(dnsCacheTTL),
	}
}

func (c *DNSCache) evictIfFullLocked(now time.Time) {
	if len(c.entries) < dnsCacheCap {
		return
	}
	for k, v := range c.entries {
		if now.After(v.expiresAt) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) >= dnsCacheCap {
		removed := 0
		for k := range c.entries {
			delete(c.entries, k)
			removed++
			if removed >= dnsCacheCap/10 {
				break
			}
		}
	}
}

// Lookup returns the most recent non-expired domain (exact or PTR) associated with ip.
func (c *DNSCache) Lookup(ip string, now time.Time) string {
	if ip == "" {
		return ""
	}
	c.mu.RLock()
	entry, ok := c.entries[ip]
	c.mu.RUnlock()
	if !ok || now.After(entry.expiresAt) {
		return ""
	}
	return entry.domain
}

// HasExact reports whether ip currently has a non-expired exact DNS/SNI/Host mapping.
func (c *DNSCache) HasExact(ip string, now time.Time) bool {
	if ip == "" {
		return false
	}
	c.mu.RLock()
	entry, ok := c.entries[ip]
	c.mu.RUnlock()
	return ok && !now.After(entry.expiresAt) && entry.priority >= prioExact
}

// Len returns the number of entries currently stored in the cache.
func (c *DNSCache) Len() int {
	c.mu.RLock()
	n := len(c.entries)
	c.mu.RUnlock()
	return n
}
