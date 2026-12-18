package packet

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestParseIPv4AndTCPAndUDP(t *testing.T) {
	// IPv4 (20 bytes) + TCP (20 bytes) + payload "hello"
	pkt := make([]byte, 45)
	pkt[0] = 0x45 // v4, IHL=5 (20 bytes)
	binary.BigEndian.PutUint16(pkt[2:4], 45)
	pkt[9] = ProtoTCP
	copy(pkt[12:16], net.IPv4(10, 10, 1, 2).To4())
	copy(pkt[16:20], net.IPv4(1, 2, 3, 4).To4())

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 54321)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	binary.BigEndian.PutUint32(tcp[4:8], 100)
	binary.BigEndian.PutUint32(tcp[8:12], 200)
	tcp[12] = 0x50 // DataOffset = 20
	tcp[13] = TCPFlagSYN | TCPFlagACK
	copy(tcp[20:], []byte("hello"))

	ip4, ok := ParseIPv4(pkt)
	if !ok {
		t.Fatal("ParseIPv4 failed on valid packet")
	}
	if !ip4.SrcIP.Equal(net.IPv4(10, 10, 1, 2)) || !ip4.DstIP.Equal(net.IPv4(1, 2, 3, 4)) || ip4.Protocol != ProtoTCP {
		t.Fatalf("unexpected IPv4 fields: %+v", ip4)
	}

	tp, ok := ParseTCP(ip4.Payload)
	if !ok {
		t.Fatal("ParseTCP failed on valid segment")
	}
	if tp.SrcPort != 54321 || tp.DstPort != 443 || tp.Flags != (TCPFlagSYN|TCPFlagACK) || string(tp.Payload) != "hello" {
		t.Fatalf("unexpected TCP fields: %+v", tp)
	}

	// UDP test
	udpBuf := make([]byte, 12)
	binary.BigEndian.PutUint16(udpBuf[0:2], 55555)
	binary.BigEndian.PutUint16(udpBuf[2:4], 53)
	binary.BigEndian.PutUint16(udpBuf[4:6], 12)
	copy(udpBuf[8:], []byte("test"))
	up, ok := ParseUDP(udpBuf)
	if !ok || up.SrcPort != 55555 || up.DstPort != 53 || string(up.Payload) != "test" {
		t.Fatalf("unexpected UDP parse: ok=%v %+v", ok, up)
	}

	// Malformed / truncated checks
	if _, ok := ParseIPv4(pkt[:10]); ok {
		t.Fatal("expected truncated IPv4 to fail")
	}
	if _, ok := ParseIPv4([]byte{0x60, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); ok {
		t.Fatal("expected IPv6 version in ParseIPv4 to fail")
	}
	if _, ok := ParseTCP(tcp[:10]); ok {
		t.Fatal("expected truncated TCP to fail")
	}
	if _, ok := ParseUDP(udpBuf[:4]); ok {
		t.Fatal("expected truncated UDP to fail")
	}
}

func TestParseICMPUnreachable(t *testing.T) {
	// ICMP Type 3 Code 13 + unused(4) + embedded IPv4(20) + embedded TCP(8)
	buf := make([]byte, 8+20+8)
	buf[0] = 3
	buf[1] = 13

	orig := buf[8:]
	orig[0] = 0x45
	binary.BigEndian.PutUint16(orig[2:4], 60) // larger than quoted bytes, must clamp safely
	orig[9] = ProtoTCP
	copy(orig[12:16], net.IPv4(192, 168, 1, 50).To4())
	copy(orig[16:20], net.IPv4(93, 184, 216, 34).To4())
	binary.BigEndian.PutUint16(orig[20:22], 49152)
	binary.BigEndian.PutUint16(orig[22:24], 8443)

	ic, ok := ParseICMPUnreachable(buf)
	if !ok {
		t.Fatal("ParseICMPUnreachable failed")
	}
	if ic.Code != 13 || ic.OrigProto != ProtoTCP || ic.OrigSrcPort != 49152 || ic.OrigDstPort != 8443 {
		t.Fatalf("unexpected ICMP parse: %+v", ic)
	}
	if !ic.OrigDstIP.Equal(net.IPv4(93, 184, 216, 34)) {
		t.Fatalf("unexpected OrigDstIP: %v", ic.OrigDstIP)
	}
	if ic.CodeDesc == "" {
		t.Fatal("expected non-empty CodeDesc")
	}

	// Non-Type-3 must fail
	buf[0] = 8
	if _, ok := ParseICMPUnreachable(buf); ok {
		t.Fatal("expected ICMP Type 8 to fail")
	}
}

func BuildTLSClientHelloForTest(serverName string) []byte {
	nameBytes := []byte(serverName)
	sniEntryLen := 1 + 2 + len(nameBytes)
	sniListLen := 2 + sniEntryLen
	extDataLen := sniListLen
	extLen := 2 + 2 + extDataLen

	// ClientHello body: version(2) + random(32) + sidLen(1) + ciphersLen(2)+cipher(2) + compLen(1)+comp(1) + extTotalLen(2) + ext
	bodyLen := 2 + 32 + 1 + 4 + 2 + 2 + extLen
	hsLen := 4 + bodyLen
	recLen := hsLen
	out := make([]byte, 5+recLen)

	out[0] = 0x16 // Handshake
	out[1] = 0x03
	out[2] = 0x01
	binary.BigEndian.PutUint16(out[3:5], uint16(recLen))

	hs := out[5:]
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(bodyLen >> 16)
	hs[2] = byte(bodyLen >> 8)
	hs[3] = byte(bodyLen)

	body := hs[4:]
	body[0] = 0x03
	body[1] = 0x03
	pos := 34
	body[pos] = 0 // SessionID len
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
	binary.BigEndian.PutUint16(body[pos:pos+2], 0x0000) // SNI extension
	binary.BigEndian.PutUint16(body[pos+2:pos+4], uint16(extDataLen))
	pos += 4
	binary.BigEndian.PutUint16(body[pos:pos+2], uint16(sniEntryLen))
	pos += 2
	body[pos] = 0x00 // host_name
	binary.BigEndian.PutUint16(body[pos+1:pos+3], uint16(len(nameBytes)))
	copy(body[pos+3:], nameBytes)
	return out
}

func TestExtractTLSSNI(t *testing.T) {
	hello := BuildTLSClientHelloForTest("blocked.corp-partner.com")
	got := ExtractTLSSNI(hello)
	if got != "blocked.corp-partner.com" {
		t.Fatalf("got SNI %q, want %q", got, "blocked.corp-partner.com")
	}
	if gotHS := ExtractTLSSNIFromHandshake(hello[5:]); gotHS != "blocked.corp-partner.com" {
		t.Fatalf("got handshake SNI %q, want %q", gotHS, "blocked.corp-partner.com")
	}
	if ExtractTLSSNI(hello[:15]) != "" {
		t.Fatal("expected truncated ClientHello to return empty SNI")
	}
	if ExtractTLSSNI([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")) != "" {
		t.Fatal("expected HTTP payload to return empty SNI")
	}
}

func TestExtractHTTPHost(t *testing.T) {
	req := []byte("GET /api/v1/status HTTP/1.1\r\nHost: internal.example.com:8080\r\nUser-Agent: test\r\n\r\n")
	if got, isConn := ExtractHTTPInfo(req); got != "internal.example.com" || isConn {
		t.Fatalf("got HTTP info (%q, %v), want (%q, false)", got, isConn, "internal.example.com")
	}
	connectReq := []byte("CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
	if got, isConn := ExtractHTTPInfo(connectReq); got != "github.com" || !isConn {
		t.Fatalf("got CONNECT info (%q, %v), want (%q, true)", got, isConn, "github.com")
	}
	if ExtractHTTPHost([]byte("BINARYDATA")) != "" {
		t.Fatal("expected non-HTTP payload to return empty host")
	}
}

func TestParseDNS(t *testing.T) {
	// DNS response for api.example.com -> 93.184.216.34 using pointer compression in answer
	buf := []byte{
		0x12, 0x34, // TxID
		0x81, 0x80, // Response, NoError
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x01, // ANCOUNT=1
		0x00, 0x00, // NSCOUNT=0
		0x00, 0x00, // ARCOUNT=0
		// Question: api.example.com
		3, 'a', 'p', 'i',
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0x00, 0x01, // QTYPE A
		0x00, 0x01, // QCLASS IN
		// Answer: pointer to offset 12 (0xC00C)
		0xC0, 0x0C,
		0x00, 0x01, // TYPE A
		0x00, 0x01, // CLASS IN
		0x00, 0x00, 0x00, 0x3C, // TTL 60
		0x00, 0x04, // RDLENGTH 4
		93, 184, 216, 34,
	}

	msg, ok := ParseDNS(buf)
	if !ok {
		t.Fatal("ParseDNS failed")
	}
	if msg.TxID != 0x1234 || !msg.IsResponse || msg.RCode != 0 || msg.QName != "api.example.com" || msg.QType != 1 {
		t.Fatalf("unexpected DNS header/question: %+v", msg)
	}
	if len(msg.Answers) != 1 || !msg.Answers[0].Equal(net.IPv4(93, 184, 216, 34)) {
		t.Fatalf("unexpected DNS answers: %+v", msg.Answers)
	}

	// Self-referential DNS pointer loop must not hang
	loop := []byte{
		0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
	}
	if _, ok := ParseDNS(loop); ok {
		t.Fatal("expected DNS pointer loop to fail cleanly")
	}
}
