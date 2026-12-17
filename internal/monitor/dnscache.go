package monitor

import (
	"sync"
	"time"
)

const (
	dnsCacheTTL = 30 * time.Minute
	dnsCacheCap = 10000
)

type dnsCacheEntry struct {
	domain    string
	expiresAt time.Time
}

// DNSCache stores passive IP-to-domain mappings observed from DNS responses.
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

// Put records a domain mapping for ip at timestamp now.
func (c *DNSCache) Put(ip string, domain string, now time.Time) {
	if ip == "" || domain == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.entries) >= dnsCacheCap {
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= dnsCacheCap {
			// Evict an arbitrary batch if still full after expiration cleanup.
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
	c.entries[ip] = dnsCacheEntry{
		domain:    domain,
		expiresAt: now.Add(dnsCacheTTL),
	}
}

// Lookup returns the most recent non-expired domain associated with ip.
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
