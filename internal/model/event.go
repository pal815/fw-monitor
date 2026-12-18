package model

import (
	"net"
	"sort"
	"strings"
	"time"
)

// BlockReason represents the detected firewall or network block category.
type BlockReason string

const (
	ReasonSynDrop     BlockReason = "SYN_DROP"
	ReasonSynRst      BlockReason = "SYN_RST"
	ReasonDpiRst      BlockReason = "DPI_RST"
	ReasonIcmpBlocked BlockReason = "ICMP_BLOCKED"
	ReasonDnsBlocked  BlockReason = "DNS_BLOCKED"

	ReasonBrowserTimeout BlockReason = "BROWSER_TIMEOUT"
	ReasonBrowserRefused BlockReason = "BROWSER_REFUSED"
	ReasonBrowserReset   BlockReason = "BROWSER_RESET"
	ReasonBrowserTLS     BlockReason = "BROWSER_TLS_ERR"
	ReasonBrowserDNS     BlockReason = "BROWSER_DNS_ERR"
	ReasonBrowserProxy   BlockReason = "BROWSER_PROXY_ERR"
	ReasonBrowserBlocked BlockReason = "BROWSER_BLOCKED"
)

// BlockEvent captures a single observed firewall block or rejection indicator.
type BlockEvent struct {
	Timestamp   time.Time
	Reason      BlockReason
	Protocol    string
	LocalIP     string
	LocalPort   uint16
	DstIP       string
	DstPort     uint16
	Domain      string
	ProcessName string
	PID         uint32
	ProcessPath string
	SynRetries  int
	Source      string
	Detail      string
}

// SummaryKey uniquely groups events for firewall allow-request summaries.
type SummaryKey struct {
	DstIP    string
	DstPort  uint16
	Protocol string
	Reason   BlockReason
}

// SummaryEntry aggregates repeated block events for a destination/reason tuple.
type SummaryEntry struct {
	DstIP      string
	DstPort    uint16
	Protocol   string
	Domain     string
	Reason     BlockReason
	Count      int
	Processes  map[string]struct{}
	FirstSeen  time.Time
	LastSeen   time.Time
	LastDetail string
}

// ProcessesString returns a sorted, comma-separated list of associated process names.
func (s *SummaryEntry) ProcessesString() string {
	if len(s.Processes) == 0 {
		return ""
	}
	names := make([]string, 0, len(s.Processes))
	for name := range s.Processes {
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

var (
	_, rfc1918_10, _  = net.ParseCIDR("10.0.0.0/8")
	_, rfc1918_172, _ = net.ParseCIDR("172.16.0.0/12")
	_, rfc1918_192, _ = net.ParseCIDR("192.168.0.0/16")
	_, ipv6ULA, _     = net.ParseCIDR("fc00::/7")
	limitedBroadcast  = net.IPv4(255, 255, 255, 255)
)

// IsAlwaysIgnoredIP reports whether ip is non-routable local/control traffic
// (nil, unspecified, loopback, multicast, link-local, or limited broadcast).
func IsAlwaysIgnoredIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.Equal(limitedBroadcast)
	}
	return false
}

// IsPrivateIP reports whether ip belongs to RFC1918 private IPv4 ranges or IPv6 ULA.
func IsPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		return rfc1918_10.Contains(ip4) || rfc1918_172.Contains(ip4) || rfc1918_192.Contains(ip4)
	}
	return ipv6ULA.Contains(ip)
}
