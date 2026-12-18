package monitor

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"fw-monitor/internal/bridge"
	"fw-monitor/internal/model"
	"fw-monitor/internal/packet"
	"fw-monitor/internal/winnet"
)

func buildIPv4TCPPacketSeq(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32, flags uint8, payload []byte) []byte {
	pkt := buildIPv4TCPPacket(srcIP, dstIP, srcPort, dstPort, flags, payload)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	return pkt
}

func buildIPv4TCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, flags uint8, payload []byte) []byte {
	totalLen := 20 + 20 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[9] = packet.ProtoTCP
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], dstIP.To4())

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 0x50
	tcp[13] = flags
	copy(tcp[20:], payload)
	return pkt
}

func buildIPv4UDPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[9] = packet.ProtoUDP
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], dstIP.To4())

	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	copy(udp[8:], payload)
	return pkt
}

func buildICMPType3Packet(responderIP, origSrcIP, origDstIP net.IP, origProto uint8, origSrcPort, origDstPort uint16, code uint8) []byte {
	// IPv4(20) + ICMP(8) + embedded IPv4(20) + embedded L4(8)
	pkt := make([]byte, 20+8+20+8)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[9] = packet.ProtoICMP
	copy(pkt[12:16], responderIP.To4())
	copy(pkt[16:20], origSrcIP.To4())

	icmp := pkt[20:]
	icmp[0] = 3
	icmp[1] = code

	orig := icmp[8:]
	orig[0] = 0x45
	binary.BigEndian.PutUint16(orig[2:4], 60)
	orig[9] = origProto
	copy(orig[12:16], origSrcIP.To4())
	copy(orig[16:20], origDstIP.To4())
	binary.BigEndian.PutUint16(orig[20:22], origSrcPort)
	binary.BigEndian.PutUint16(orig[22:24], origDstPort)
	return pkt
}

func buildDNSQuery(txID uint16, domain string) []byte {
	var q []byte
	labels := splitLabels(domain)
	for _, lb := range labels {
		q = append(q, byte(len(lb)))
		q = append(q, []byte(lb)...)
	}
	q = append(q, 0)
	buf := make([]byte, 12+len(q)+4)
	binary.BigEndian.PutUint16(buf[0:2], txID)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100)
	binary.BigEndian.PutUint16(buf[4:6], 1)
	copy(buf[12:], q)
	binary.BigEndian.PutUint16(buf[12+len(q):], 1)
	binary.BigEndian.PutUint16(buf[12+len(q)+2:], 1)
	return buf
}

func buildDNSResponse(txID uint16, domain string, rcode uint8, ansIP net.IP) []byte {
	q := buildDNSQuery(txID, domain)
	flags := uint16(0x8180) | uint16(rcode&0x0F)
	binary.BigEndian.PutUint16(q[2:4], flags)
	if rcode != 0 || ansIP == nil {
		return q
	}
	binary.BigEndian.PutUint16(q[6:8], 1)
	ans := []byte{
		0xC0, 0x0C,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x3C,
		0x00, 0x04,
	}
	ans = append(ans, ansIP.To4()...)
	return append(q, ans...)
}

func splitLabels(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func buildTLSClientHello(serverName string) []byte {
	nameBytes := []byte(serverName)
	sniEntryLen := 1 + 2 + len(nameBytes)
	sniListLen := 2 + sniEntryLen
	extDataLen := sniListLen
	extLen := 2 + 2 + extDataLen

	bodyLen := 2 + 32 + 1 + 4 + 2 + 2 + extLen
	hsLen := 4 + bodyLen
	out := make([]byte, 5+hsLen)

	out[0] = 0x16
	out[1] = 0x03
	out[2] = 0x01
	binary.BigEndian.PutUint16(out[3:5], uint16(hsLen))

	hs := out[5:]
	hs[0] = 0x01
	hs[1] = byte(bodyLen >> 16)
	hs[2] = byte(bodyLen >> 8)
	hs[3] = byte(bodyLen)

	body := hs[4:]
	body[0] = 0x03
	body[1] = 0x03
	pos := 34
	body[pos] = 0
	pos++
	binary.BigEndian.PutUint16(body[pos:pos+2], 2)
	pos += 2
	binary.BigEndian.PutUint16(body[pos:pos+2], 0x1301)
	pos += 2
	body[pos] = 1
	body[pos+1] = 0
	pos += 2

	binary.BigEndian.PutUint16(body[pos:pos+2], uint16(extLen))
	pos += 2
	binary.BigEndian.PutUint16(body[pos:pos+2], 0x0000)
	binary.BigEndian.PutUint16(body[pos+2:pos+4], uint16(extDataLen))
	pos += 4
	binary.BigEndian.PutUint16(body[pos:pos+2], uint16(sniEntryLen))
	pos += 2
	body[pos] = 0x00
	binary.BigEndian.PutUint16(body[pos+1:pos+3], uint16(len(nameBytes)))
	copy(body[pos+3:], nameBytes)
	return out
}

func newTestEngine(events *[]model.BlockEvent) *Engine {
	e := NewEngine(Config{
		SynTimeout: 4 * time.Second,
		IncludeDNS: true,
		OnEvent: func(ev model.BlockEvent) {
			*events = append(*events, ev)
		},
	})
	e.tcpLookup = func(localIP string, localPort uint16, remoteIP string, remotePort uint16) (uint32, bool) {
		return 1234, true
	}
	e.tcpSnapshot = func() ([]winnet.TCPEntry, error) {
		return nil, nil
	}
	return e
}

func TestEngineSynDropAndPassiveDNS(t *testing.T) {
	var events []model.BlockEvent
	e := newTestEngine(&events)

	localIP := net.IPv4(10, 20, 30, 40)
	dnsServer := net.IPv4(8, 8, 8, 8)
	targetIP := net.IPv4(93, 184, 216, 34)
	localSet := map[string]struct{}{localIP.String(): {}}

	t0 := time.Date(2026, 12, 17, 15, 0, 0, 0, time.Local)

	// 1. Passive DNS resolution populates DNSCache
	e.HandlePacket(localSet, buildIPv4UDPPacket(localIP, dnsServer, 50001, 53, buildDNSQuery(0x1111, "blocked.partner.com")), t0)
	e.HandlePacket(localSet, buildIPv4UDPPacket(dnsServer, localIP, 53, 50001, buildDNSResponse(0x1111, "blocked.partner.com", 0, targetIP)), t0.Add(20*time.Millisecond))

	// 2. Outbound SYN + retransmit -> no response -> Sweep after 4s emits SYN_DROP with domain
	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, targetIP, 49152, 443, packet.TCPFlagSYN, nil), t0.Add(50*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, targetIP, 49152, 443, packet.TCPFlagSYN, nil), t0.Add(1050*time.Millisecond))
	e.Sweep(t0.Add(4100 * time.Millisecond))

	if len(events) != 1 {
		t.Fatalf("expected 1 SYN_DROP event, got %d: %+v", len(events), events)
	}
	ev := events[0]
	if ev.Reason != model.ReasonSynDrop || ev.DstIP != targetIP.String() || ev.DstPort != 443 || ev.Domain != "blocked.partner.com" || ev.SynRetries != 2 {
		t.Fatalf("unexpected SYN_DROP event: %+v", ev)
	}
}

func TestEngineSynRstAndDedup(t *testing.T) {
	var events []model.BlockEvent
	e := newTestEngine(&events)

	localIP := net.IPv4(10, 20, 30, 40)
	targetIP := net.IPv4(1, 2, 3, 4)
	localSet := map[string]struct{}{localIP.String(): {}}
	t0 := time.Date(2026, 12, 17, 15, 0, 0, 0, time.Local)

	// Flow 1: SYN -> RST -> SYN_RST
	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, targetIP, 50010, 8443, packet.TCPFlagSYN, nil), t0)
	e.HandlePacket(localSet, buildIPv4TCPPacket(targetIP, localIP, 8443, 50010, packet.TCPFlagRST|packet.TCPFlagACK, nil), t0.Add(10*time.Millisecond))

	// Flow 2 (same destination & process within dedup window) -> must be suppressed
	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, targetIP, 50011, 8443, packet.TCPFlagSYN, nil), t0.Add(1*time.Second))
	e.HandlePacket(localSet, buildIPv4TCPPacket(targetIP, localIP, 8443, 50011, packet.TCPFlagRST|packet.TCPFlagACK, nil), t0.Add(1010*time.Millisecond))

	if len(events) != 1 {
		t.Fatalf("expected 1 deduplicated SYN_RST event, got %d", len(events))
	}
	if events[0].Reason != model.ReasonSynRst {
		t.Fatalf("expected ReasonSynRst, got %s", events[0].Reason)
	}

	// Flow 3 after dedup cooldown (5s) -> emitted again
	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, targetIP, 50012, 8443, packet.TCPFlagSYN, nil), t0.Add(6*time.Second))
	e.HandlePacket(localSet, buildIPv4TCPPacket(targetIP, localIP, 8443, 50012, packet.TCPFlagRST|packet.TCPFlagACK, nil), t0.Add(6010*time.Millisecond))
	if len(events) != 2 {
		t.Fatalf("expected 2nd SYN_RST after dedup cooldown, got %d", len(events))
	}
}

func TestEngineDpiRstWithTLSSNI(t *testing.T) {
	var events []model.BlockEvent
	e := newTestEngine(&events)

	localIP := net.IPv4(10, 20, 30, 40)
	targetIP := net.IPv4(151, 101, 1, 69)
	localSet := map[string]struct{}{localIP.String(): {}}
	t0 := time.Date(2026, 12, 17, 15, 0, 0, 0, time.Local)

	sniHello := buildTLSClientHello("dpi-blocked.example.org")

	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, targetIP, 51000, 443, packet.TCPFlagSYN, nil), t0)
	e.HandlePacket(localSet, buildIPv4TCPPacket(targetIP, localIP, 443, 51000, packet.TCPFlagSYN|packet.TCPFlagACK, nil), t0.Add(10*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, targetIP, 51000, 443, packet.TCPFlagPSH|packet.TCPFlagACK, sniHello), t0.Add(20*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacket(targetIP, localIP, 443, 51000, packet.TCPFlagRST, nil), t0.Add(40*time.Millisecond))

	if len(events) != 1 {
		t.Fatalf("expected 1 DPI_RST event, got %d: %+v", len(events), events)
	}
	if events[0].Reason != model.ReasonDpiRst || events[0].Domain != "dpi-blocked.example.org" {
		t.Fatalf("unexpected DPI_RST event: %+v", events[0])
	}
}

func TestEngineICMPBlockedAndDNSRefused(t *testing.T) {
	var events []model.BlockEvent
	e := newTestEngine(&events)

	localIP := net.IPv4(10, 20, 30, 40)
	fwIP := net.IPv4(10, 20, 0, 1)
	targetIP := net.IPv4(198, 51, 100, 77)
	dnsServer := net.IPv4(168, 126, 63, 1)
	localSet := map[string]struct{}{localIP.String(): {}}
	t0 := time.Date(2026, 12, 17, 15, 0, 0, 0, time.Local)

	// ICMP Code 13
	e.HandlePacket(localSet, buildICMPType3Packet(fwIP, localIP, targetIP, packet.ProtoTCP, 52000, 22, 13), t0)
	if len(events) != 1 || events[0].Reason != model.ReasonIcmpBlocked || events[0].DstPort != 22 {
		t.Fatalf("unexpected ICMP event: %+v", events)
	}

	// DNS REFUSED (RCODE=5)
	e.HandlePacket(localSet, buildIPv4UDPPacket(localIP, dnsServer, 53000, 53, buildDNSQuery(0x2222, "malicious.corp.test")), t0)
	e.HandlePacket(localSet, buildIPv4UDPPacket(dnsServer, localIP, 53, 53000, buildDNSResponse(0x2222, "malicious.corp.test", 5, nil)), t0.Add(15*time.Millisecond))

	if len(events) != 2 || events[1].Reason != model.ReasonDnsBlocked || events[1].Domain != "malicious.corp.test" {
		t.Fatalf("unexpected DNS_BLOCKED event: %+v", events)
	}
}

func TestEngineExcludePrivateIP(t *testing.T) {
	var events []model.BlockEvent
	e := newTestEngine(&events)
	e.SetExcludePrivate(true)

	localIP := net.IPv4(10, 20, 30, 40)
	privateTarget := net.IPv4(10, 99, 88, 77)
	localSet := map[string]struct{}{localIP.String(): {}}
	t0 := time.Date(2026, 12, 17, 15, 0, 0, 0, time.Local)

	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, privateTarget, 55000, 443, packet.TCPFlagSYN, nil), t0)
	e.HandlePacket(localSet, buildIPv4TCPPacket(privateTarget, localIP, 443, 55000, packet.TCPFlagRST, nil), t0.Add(10*time.Millisecond))

	if len(events) != 0 {
		t.Fatalf("expected private IP event to be excluded, got %+v", events)
	}

	// Now disable exclusion -> should emit
	e.SetExcludePrivate(false)
	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, privateTarget, 55001, 443, packet.TCPFlagSYN, nil), t0.Add(100*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacket(privateTarget, localIP, 443, 55001, packet.TCPFlagRST, nil), t0.Add(110*time.Millisecond))

	if len(events) != 1 {
		t.Fatalf("expected private IP event when exclusion disabled, got %d", len(events))
	}
}

func TestDNSCachePriority(t *testing.T) {
	c := NewDNSCache()
	t0 := time.Now()

	c.PutPTR("1.2.3.4", "edge-1-2-3-4.cdn.example.net.", t0)
	if got := c.Lookup("1.2.3.4", t0); got != "PTR: edge-1-2-3-4.cdn.example.net" {
		t.Fatalf("got %q, want PTR prefix", got)
	}
	if c.HasExact("1.2.3.4", t0) {
		t.Fatal("expected HasExact=false for PTR entry")
	}

	c.PutExact("1.2.3.4", "api.corp.com.", t0.Add(time.Second))
	if got := c.Lookup("1.2.3.4", t0.Add(time.Second)); got != "api.corp.com" {
		t.Fatalf("got %q, want api.corp.com", got)
	}
	if !c.HasExact("1.2.3.4", t0.Add(time.Second)) {
		t.Fatal("expected HasExact=true after PutExact")
	}

	// PutPTR must NOT overwrite exact entry
	c.PutPTR("1.2.3.4", "other.host", t0.Add(2*time.Second))
	if got := c.Lookup("1.2.3.4", t0.Add(2*time.Second)); got != "api.corp.com" {
		t.Fatalf("PutPTR overwrote exact entry: got %q", got)
	}
}

func TestOutboundAckTransitionAndPassiveSNILearning(t *testing.T) {
	var events []model.BlockEvent
	var resolved []string
	e := NewEngine(Config{
		SynTimeout: 4 * time.Second,
		IncludeDNS: true,
		OnEvent:    func(ev model.BlockEvent) { events = append(events, ev) },
		OnDomainResolved: func(ip, domain string) {
			resolved = append(resolved, ip+"="+domain)
		},
	})
	e.tcpLookup = func(string, uint16, string, uint16) (uint32, bool) { return 0, false }

	localIP := net.IPv4(10, 20, 30, 40)
	targetIP := net.IPv4(203, 0, 113, 50)
	localSet := map[string]struct{}{localIP.String(): {}}
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.Local)

	// 1. Outbound SYN, inbound SYN-ACK was missed (e.g., Windows Firewall dropped inbound on raw socket),
	//    then outbound ACK + TLS ClientHello is observed.
	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, targetIP, 56000, 443, packet.TCPFlagSYN, nil), t0)
	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, targetIP, 56000, 443, packet.TCPFlagPSH|packet.TCPFlagACK, buildTLSClientHello("sni.learned.example.com")), t0.Add(20*time.Millisecond))

	// Sweep after timeout -> must NOT emit false SYN_DROP because outbound ACK transitioned state to Established!
	e.Sweep(t0.Add(5 * time.Second))
	if len(events) != 0 {
		t.Fatalf("expected 0 SYN_DROP when outbound ACK/payload observed, got %+v", events)
	}

	// 2. Also verify SNI learned passively into dnsCache even for a flow without prior SYN
	otherIP := net.IPv4(203, 0, 113, 51)
	e.HandlePacket(localSet, buildIPv4TCPPacket(localIP, otherIP, 56001, 443, packet.TCPFlagPSH|packet.TCPFlagACK, buildTLSClientHello("nosyn.example.com")), t0)
	if got := e.dnsCache.Lookup(otherIP.String(), t0); got != "nosyn.example.com" {
		t.Fatalf("expected passive SNI in dnsCache, got %q", got)
	}
	if len(resolved) < 2 {
		t.Fatalf("expected OnDomainResolved callbacks, got %v", resolved)
	}
}

func TestAsyncPTRFallback(t *testing.T) {
	var resolvedIP, resolvedDom string
	e := NewEngine(Config{
		EnablePTR: true,
		OnDomainResolved: func(ip, domain string) {
			resolvedIP = ip
			resolvedDom = domain
		},
	})
	e.ptrLookup = func(ctx context.Context, ip string) ([]string, error) {
		return []string{"blocked-host.example.org."}, nil
	}

	e.resolvePTR("198.51.100.88")
	if resolvedIP != "198.51.100.88" || resolvedDom != "PTR: blocked-host.example.org" {
		t.Fatalf("unexpected PTR callback: ip=%q dom=%q", resolvedIP, resolvedDom)
	}
	if got := e.dnsCache.Lookup("198.51.100.88", time.Now()); got != "PTR: blocked-host.example.org" {
		t.Fatalf("expected PTR cached, got %q", got)
	}
}

func TestSplitTCPClientHelloReassemblyAndDPIRST(t *testing.T) {
	var events []model.BlockEvent
	var resolved []string
	e := NewEngine(Config{
		SynTimeout: 4 * time.Second,
		OnEvent:    func(ev model.BlockEvent) { events = append(events, ev) },
		OnDomainResolved: func(ip, domain string) {
			resolved = append(resolved, ip+"="+domain)
		},
	})
	e.tcpLookup = func(string, uint16, string, uint16) (uint32, bool) { return 0, false }

	localIP := net.IPv4(10, 20, 30, 40)
	targetIP := net.IPv4(151, 101, 2, 132)
	localSet := map[string]struct{}{localIP.String(): {}}
	t0 := time.Date(2026, 12, 18, 11, 0, 0, 0, time.Local)

	// Build a ~1800-byte post-quantum ClientHello (like Chromium X25519MLKEM768)
	bigRec := buildLargeTLSRecord("chrome-pq.example.com", 1400)
	seg1 := bigRec[:1460]
	seg2 := bigRec[1460:]

	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(localIP, targetIP, 57000, 443, 1000, packet.TCPFlagSYN, nil), t0)
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(targetIP, localIP, 443, 57000, 5000, packet.TCPFlagSYN|packet.TCPFlagACK, nil), t0.Add(10*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(localIP, targetIP, 57000, 443, 1001, packet.TCPFlagACK, seg1), t0.Add(20*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(localIP, targetIP, 57000, 443, 1001+1460, packet.TCPFlagPSH|packet.TCPFlagACK, seg2), t0.Add(21*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(targetIP, localIP, 443, 57000, 5001, packet.TCPFlagRST, nil), t0.Add(40*time.Millisecond))

	if len(events) != 1 || events[0].Reason != model.ReasonDpiRst || events[0].Domain != "chrome-pq.example.com" {
		t.Fatalf("expected DPI_RST with reassembled SNI, got %+v", events)
	}
	if got := e.dnsCache.Lookup(targetIP.String(), t0); got != "chrome-pq.example.com" {
		t.Fatalf("expected dnsCache populated from split ClientHello, got %q", got)
	}
	if len(resolved) == 0 {
		t.Fatal("expected OnDomainResolved to be triggered")
	}
	if st := e.Stats(); st.SNIMappings != 1 || st.OutboundPkts == 0 {
		t.Fatalf("unexpected EngineStats after split SNI: %+v", st)
	}
}

func TestSplitTCPClientHelloReassemblyEvenWithPrefilledCache(t *testing.T) {
	var events []model.BlockEvent
	e := newTestEngine(&events)

	localIP := net.IPv4(10, 20, 30, 40)
	cdnIP := net.IPv4(13, 107, 42, 14)
	localSet := map[string]struct{}{localIP.String(): {}}
	t0 := time.Date(2026, 12, 18, 11, 5, 0, 0, time.Local)

	// Shared CDN IP pre-populated with a stale/shared domain
	e.dnsCache.PutExact(cdnIP.String(), "shared-cdn.msn.com", t0)

	bigRec := buildLargeTLSRecord("actual-edge-site.example.com", 1400)
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(localIP, cdnIP, 57100, 443, 2000, packet.TCPFlagSYN, nil), t0)
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(cdnIP, localIP, 443, 57100, 6000, packet.TCPFlagSYN|packet.TCPFlagACK, nil), t0.Add(5*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(localIP, cdnIP, 57100, 443, 2001, packet.TCPFlagACK, bigRec[:1460]), t0.Add(10*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(localIP, cdnIP, 57100, 443, 2001+1460, packet.TCPFlagPSH|packet.TCPFlagACK, bigRec[1460:]), t0.Add(11*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(cdnIP, localIP, 443, 57100, 6001, packet.TCPFlagRST, nil), t0.Add(20*time.Millisecond))

	if len(events) != 1 || events[0].Domain != "actual-edge-site.example.com" {
		t.Fatalf("expected split SNI to override prefilled shared CDN domain, got %+v", events)
	}
}

func TestHTTPConnectDoesNotPolluteGlobalDNSCache(t *testing.T) {
	var events []model.BlockEvent
	e := newTestEngine(&events)

	localIP := net.IPv4(10, 20, 30, 40)
	proxyIP := net.IPv4(10, 20, 1, 250)
	localSet := map[string]struct{}{localIP.String(): {}}
	t0 := time.Date(2026, 12, 18, 11, 0, 0, 0, time.Local)

	connectReq := []byte("CONNECT blocked-site.example.com:443 HTTP/1.1\r\nHost: blocked-site.example.com:443\r\n\r\n")
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(localIP, proxyIP, 58000, 8080, 1, packet.TCPFlagSYN, nil), t0)
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(proxyIP, localIP, 8080, 58000, 10, packet.TCPFlagSYN|packet.TCPFlagACK, nil), t0.Add(5*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(localIP, proxyIP, 58000, 8080, 2, packet.TCPFlagPSH|packet.TCPFlagACK, connectReq), t0.Add(10*time.Millisecond))
	e.HandlePacket(localSet, buildIPv4TCPPacketSeq(proxyIP, localIP, 8080, 58000, 11, packet.TCPFlagRST, nil), t0.Add(20*time.Millisecond))

	if len(events) != 1 || events[0].Domain != "blocked-site.example.com" {
		t.Fatalf("expected flow event to retain CONNECT host, got %+v", events)
	}
	if got := e.dnsCache.Lookup(proxyIP.String(), t0); got != "" {
		t.Fatalf("expected global dnsCache for proxy IP to stay empty, got %q", got)
	}
}

func TestOutboundQUICInitialSNIExtraction(t *testing.T) {
	var events []model.BlockEvent
	var resolvedIP, resolvedDom string
	e := NewEngine(Config{
		OnEvent: func(ev model.BlockEvent) { events = append(events, ev) },
		OnDomainResolved: func(ip, domain string) {
			resolvedIP = ip
			resolvedDom = domain
		},
	})

	localIP := net.IPv4(10, 20, 30, 40)
	targetIP := net.IPv4(142, 250, 207, 14)
	localSet := map[string]struct{}{localIP.String(): {}}
	t0 := time.Date(2026, 12, 18, 11, 0, 0, 0, time.Local)

	dcid := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11}
	hs := buildLargeTLSRecord("edge-http3.example.net", 1300)[5:]
	q1 := buildTestQUICV1Packet(dcid, 1, 0, hs[:1050])
	q2 := buildTestQUICV1Packet(dcid, 2, 1050, hs[1050:])

	e.HandlePacket(localSet, buildIPv4UDPPacket(localIP, targetIP, 59000, 443, q1), t0)
	e.HandlePacket(localSet, buildIPv4UDPPacket(localIP, targetIP, 59000, 443, q2), t0.Add(5*time.Millisecond))

	if resolvedIP != targetIP.String() || resolvedDom != "edge-http3.example.net" {
		t.Fatalf("QUIC SNI not extracted: ip=%q dom=%q", resolvedIP, resolvedDom)
	}
	if got := e.dnsCache.Lookup(targetIP.String(), t0); got != "edge-http3.example.net" {
		t.Fatalf("expected QUIC SNI in dnsCache, got %q", got)
	}
}

func TestOutboundDNSQueryAssistAndInboundGuard(t *testing.T) {
	var events []model.BlockEvent
	e := NewEngine(Config{
		IncludeDNS: true,
		OnEvent:    func(ev model.BlockEvent) { events = append(events, ev) },
	})
	e.hostLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host == "browser-async.example.com" {
			return []net.IPAddr{{IP: net.IPv4(198, 51, 100, 99)}}, nil
		}
		return nil, nil
	}

	localIP := net.IPv4(10, 20, 30, 40)
	dnsServer := net.IPv4(8, 8, 8, 8)
	localSet := map[string]struct{}{localIP.String(): {}}
	t0 := time.Date(2026, 12, 18, 11, 0, 0, 0, time.Local)

	// Outbound UDP 53 query (no inbound packet received -> Windows Firewall may drop inbound raw socket packets)
	e.HandlePacket(localSet, buildIPv4UDPPacket(localIP, dnsServer, 59500, 53, buildDNSQuery(0x3333, "browser-async.example.com")), t0)

	// After 250ms, Sweep triggers DNS Assist
	e.Sweep(t0.Add(250 * time.Millisecond))
	select {
	case dom := <-e.dnsAssistCh:
		e.resolveDNSAssist(dom)
	default:
		t.Fatal("expected DNS assist request to be queued")
	}

	if got := e.dnsCache.Lookup("198.51.100.99", t0); got != "browser-async.example.com" {
		t.Fatalf("expected DNS assist to populate cache, got %q", got)
	}

	// After 4s with inboundPkts == 0, must NOT emit false DNS_BLOCKED timeout!
	e.Sweep(t0.Add(4 * time.Second))
	if len(events) != 0 {
		t.Fatalf("expected no false DNS_BLOCKED timeout when inboundPkts==0, got %+v", events)
	}
}

func buildLargeTLSRecord(serverName string, keySharePadLen int) []byte {
	nameBytes := []byte(serverName)
	sniEntryLen := 1 + 2 + len(nameBytes)
	sniListLen := 2 + sniEntryLen
	sniExtLen := 2 + 2 + sniListLen
	ksExtLen := 2 + 2 + keySharePadLen
	extTotalLen := ksExtLen + sniExtLen
	bodyLen := 2 + 32 + 1 + 4 + 2 + 2 + extTotalLen
	hsLen := 4 + bodyLen
	out := make([]byte, 5+hsLen)
	out[0] = 0x16
	out[1] = 0x03
	out[2] = 0x01
	binary.BigEndian.PutUint16(out[3:5], uint16(hsLen))
	hs := out[5:]
	hs[0] = 0x01
	hs[1] = byte(bodyLen >> 16)
	hs[2] = byte(bodyLen >> 8)
	hs[3] = byte(bodyLen)
	body := hs[4:]
	body[0], body[1] = 0x03, 0x03
	pos := 35
	binary.BigEndian.PutUint16(body[pos:pos+2], 2)
	pos += 2
	binary.BigEndian.PutUint16(body[pos:pos+2], 0x1301)
	pos += 2
	body[pos] = 1
	pos += 2
	binary.BigEndian.PutUint16(body[pos:pos+2], uint16(extTotalLen))
	pos += 2
	binary.BigEndian.PutUint16(body[pos:pos+2], 0x0033)
	binary.BigEndian.PutUint16(body[pos+2:pos+4], uint16(keySharePadLen))
	pos += 4 + keySharePadLen
	binary.BigEndian.PutUint16(body[pos:pos+2], 0x0000)
	binary.BigEndian.PutUint16(body[pos+2:pos+4], uint16(sniListLen))
	pos += 4
	binary.BigEndian.PutUint16(body[pos:pos+2], uint16(sniEntryLen))
	pos += 2
	body[pos] = 0x00
	binary.BigEndian.PutUint16(body[pos+1:pos+3], uint16(len(nameBytes)))
	copy(body[pos+3:], nameBytes)
	return out
}

func buildTestQUICV1Packet(dcid []byte, pn uint32, cryptoOffset uint64, cryptoData []byte) []byte {
	varint := func(dst []byte, v uint64) []byte {
		if v <= 0x3F {
			return append(dst, byte(v))
		}
		return append(dst, byte(0x40|(v>>8)), byte(v))
	}
	var pt []byte
	pt = append(pt, 0x06)
	pt = varint(pt, cryptoOffset)
	pt = varint(pt, uint64(len(cryptoData)))
	pt = append(pt, cryptoData...)
	for len(pt) < 24 {
		pt = append(pt, 0x00)
	}

	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	hkdfExt := func(s, d []byte) []byte {
		m := hmac.New(sha256.New, s)
		_, _ = m.Write(d)
		return m.Sum(nil)
	}
	hkdfLbl := func(sec []byte, lbl string, l int) []byte {
		fl := "tls13 " + lbl
		info := append([]byte{byte(l >> 8), byte(l), byte(len(fl))}, fl...)
		info = append(info, 0)
		m := hmac.New(sha256.New, sec)
		_, _ = m.Write(info)
		_, _ = m.Write([]byte{1})
		return m.Sum(nil)[:l]
	}
	csec := hkdfLbl(hkdfExt(salt, dcid), "client in", 32)
	key := hkdfLbl(csec, "quic key", 16)
	iv := hkdfLbl(csec, "quic iv", 12)
	hp := hkdfLbl(csec, "quic hp", 16)

	pnBytes := []byte{byte(pn >> 8), byte(pn)}
	var hdr []byte
	hdr = append(hdr, 0xC1, 0, 0, 0, 1, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0, 0)
	hdr = varint(hdr, uint64(2+len(pt)+16))
	pnOff := len(hdr)
	hdr = append(hdr, pnBytes...)

	var nonce [12]byte
	copy(nonce[:], iv)
	nonce[10] ^= pnBytes[0]
	nonce[11] ^= pnBytes[1]

	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	ct := gcm.Seal(nil, nonce[:], pt, hdr)
	pkt := append(hdr, ct...)

	hpBlk, _ := aes.NewCipher(hp)
	var mask [16]byte
	hpBlk.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0F
	pkt[pnOff] ^= mask[1]
	pkt[pnOff+1] ^= mask[2]
	return pkt
}

func TestIngestBrowserEventResolvesIPAndBackfillsDomain(t *testing.T) {
	var events []model.BlockEvent
	var resolved []string
	e := NewEngine(Config{
		OnEvent: func(ev model.BlockEvent) { events = append(events, ev) },
		OnDomainResolved: func(ip, domain string) {
			resolved = append(resolved, ip+"="+domain)
		},
	})
	e.hostLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host == "sub.example.co.kr" {
			return []net.IPAddr{{IP: net.IPv4(211, 233, 209, 28)}}, nil
		}
		return nil, nil
	}

	t0 := time.Date(2026, 12, 18, 12, 40, 0, 0, time.Local)
	e.IngestBrowserEvent(bridge.BrowserEventPayload{
		URL:       "https://sub.example.co.kr/script.js",
		Host:      "sub.example.co.kr",
		Port:      443,
		IP:        "",
		Error:     "net::ERR_CONNECTION_TIMED_OUT",
		Initiator: "https://www.samsung.com",
		Type:      "script",
		Browser:   "msedge.exe",
	}, model.ReasonBrowserTimeout, t0)

	if len(events) != 1 {
		t.Fatalf("expected 1 browser event, got %d", len(events))
	}
	ev := events[0]
	if ev.Reason != model.ReasonBrowserTimeout || ev.DstIP != "211.233.209.28" || ev.Domain != "sub.example.co.kr" || ev.ProcessName != "msedge.exe" {
		t.Fatalf("unexpected browser event: %+v", ev)
	}
	if len(resolved) != 1 || resolved[0] != "211.233.209.28=sub.example.co.kr" {
		t.Fatalf("expected OnDomainResolved backfill, got %v", resolved)
	}
	if st := e.Stats(); st.BrowserEvents != 1 || st.BrowserDNSMappings != 1 {
		t.Fatalf("unexpected browser stats: %+v", st)
	}
}

func TestIngestBrowserDNS(t *testing.T) {
	var resolvedIP, resolvedDom string
	e := NewEngine(Config{
		OnDomainResolved: func(ip, domain string) {
			resolvedIP = ip
			resolvedDom = domain
		},
	})
	t0 := time.Now()
	e.IngestBrowserDNS("::ffff:211.233.209.28", "shop-api.samsung.com.", t0)

	if resolvedIP != "211.233.209.28" || resolvedDom != "shop-api.samsung.com" {
		t.Fatalf("unexpected callback: ip=%q dom=%q", resolvedIP, resolvedDom)
	}
	if got := e.dnsCache.Lookup("211.233.209.28", t0); got != "shop-api.samsung.com" {
		t.Fatalf("expected exact domain in dnsCache, got %q", got)
	}
	if st := e.Stats(); st.BrowserDNSMappings != 1 {
		t.Fatalf("expected BrowserDNSMappings=1, got %d", st.BrowserDNSMappings)
	}
}
