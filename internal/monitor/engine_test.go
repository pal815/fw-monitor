package monitor

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"fw-monitor/internal/model"
	"fw-monitor/internal/packet"
	"fw-monitor/internal/winnet"
)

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
