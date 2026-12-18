package packet

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

const (
	ProtoICMP uint8 = 1
	ProtoTCP  uint8 = 6
	ProtoUDP  uint8 = 17
)

const (
	TCPFlagFIN uint8 = 0x01
	TCPFlagSYN uint8 = 0x02
	TCPFlagRST uint8 = 0x04
	TCPFlagPSH uint8 = 0x08
	TCPFlagACK uint8 = 0x10
)

// IPv4Packet holds parsed fields from an IPv4 packet.
type IPv4Packet struct {
	SrcIP    net.IP
	DstIP    net.IP
	Protocol uint8
	Payload  []byte
}

// TCPPacket holds parsed fields from a TCP segment.
type TCPPacket struct {
	SrcPort uint16
	DstPort uint16
	Seq     uint32
	Ack     uint32
	Flags   uint8
	Payload []byte
}

// UDPPacket holds parsed fields from a UDP datagram.
type UDPPacket struct {
	SrcPort uint16
	DstPort uint16
	Payload []byte
}

// ICMPUnreachable holds parsed fields from an ICMP Type 3 Destination Unreachable packet.
type ICMPUnreachable struct {
	Code        uint8
	CodeDesc    string
	OrigProto   uint8
	OrigSrcIP   net.IP
	OrigSrcPort uint16
	OrigDstIP   net.IP
	OrigDstPort uint16
}

// DNSMessage holds parsed fields from a DNS query or response.
type DNSMessage struct {
	TxID       uint16
	IsResponse bool
	RCode      uint8
	QName      string
	QType      uint16
	Answers    []net.IP
}

// ParseIPv4 parses an IPv4 packet with strict bounds checking.
func ParseIPv4(b []byte) (IPv4Packet, bool) {
	if len(b) < 20 {
		return IPv4Packet{}, false
	}
	if b[0]>>4 != 4 {
		return IPv4Packet{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || ihl > len(b) {
		return IPv4Packet{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(b[2:4]))
	if totalLen == 0 || totalLen > len(b) {
		totalLen = len(b)
	}
	if totalLen < ihl {
		return IPv4Packet{}, false
	}
	src := make(net.IP, 4)
	dst := make(net.IP, 4)
	copy(src, b[12:16])
	copy(dst, b[16:20])

	return IPv4Packet{
		SrcIP:    src,
		DstIP:    dst,
		Protocol: b[9],
		Payload:  b[ihl:totalLen],
	}, true
}

// ParseTCP parses a TCP header and payload with strict bounds checking.
func ParseTCP(b []byte) (TCPPacket, bool) {
	if len(b) < 20 {
		return TCPPacket{}, false
	}
	dataOffset := int(b[12]>>4) * 4
	if dataOffset < 20 || dataOffset > len(b) {
		return TCPPacket{}, false
	}
	return TCPPacket{
		SrcPort: binary.BigEndian.Uint16(b[0:2]),
		DstPort: binary.BigEndian.Uint16(b[2:4]),
		Seq:     binary.BigEndian.Uint32(b[4:8]),
		Ack:     binary.BigEndian.Uint32(b[8:12]),
		Flags:   b[13],
		Payload: b[dataOffset:],
	}, true
}

// ParseUDP parses a UDP header and payload with strict bounds checking.
func ParseUDP(b []byte) (UDPPacket, bool) {
	if len(b) < 8 {
		return UDPPacket{}, false
	}
	udpLen := int(binary.BigEndian.Uint16(b[4:6]))
	end := len(b)
	if udpLen >= 8 && udpLen < end {
		end = udpLen
	}
	return UDPPacket{
		SrcPort: binary.BigEndian.Uint16(b[0:2]),
		DstPort: binary.BigEndian.Uint16(b[2:4]),
		Payload: b[8:end],
	}, true
}

// ParseICMPUnreachable parses an ICMP Type 3 (Destination Unreachable) message
// and extracts the embedded original flow tuple.
func ParseICMPUnreachable(b []byte) (ICMPUnreachable, bool) {
	if len(b) < 8 || b[0] != 3 {
		return ICMPUnreachable{}, false
	}
	code := b[1]
	orig, ok := ParseIPv4(b[8:])
	if !ok || len(orig.Payload) < 4 {
		return ICMPUnreachable{}, false
	}
	return ICMPUnreachable{
		Code:        code,
		CodeDesc:    icmpUnreachableDesc(code),
		OrigProto:   orig.Protocol,
		OrigSrcIP:   orig.SrcIP,
		OrigSrcPort: binary.BigEndian.Uint16(orig.Payload[0:2]),
		OrigDstIP:   orig.DstIP,
		OrigDstPort: binary.BigEndian.Uint16(orig.Payload[2:4]),
	}, true
}

func icmpUnreachableDesc(code uint8) string {
	switch code {
	case 0:
		return "네트워크 도달 불가 (Network Unreachable)"
	case 1:
		return "호스트 도달 불가 (Host Unreachable)"
	case 2:
		return "프로토콜 도달 불가 (Protocol Unreachable)"
	case 3:
		return "포트 도달 불가 (Port Unreachable)"
	case 9:
		return "네트워크 관리자 차단 (Communication with Destination Network Administratively Prohibited)"
	case 10:
		return "호스트 관리자 차단 (Communication with Destination Host Administratively Prohibited)"
	case 13:
		return "방화벽 필터링 차단 (Communication Administratively Prohibited)"
	default:
		return fmt.Sprintf("ICMP 도달 불가 (Code %d)", code)
	}
}

// ExtractTLSSNI extracts the Server Name Indication (SNI) from a TLS ClientHello record.
func ExtractTLSSNI(payload []byte) string {
	if len(payload) < 5 {
		return ""
	}
	// TLS Record: ContentType Handshake (0x16), LegacyVersion 0x03 0x00..0x04
	if payload[0] != 0x16 || payload[1] != 0x03 || payload[2] > 0x04 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	recEnd := 5 + recLen
	if recEnd > len(payload) {
		recEnd = len(payload)
	}
	return ExtractTLSSNIFromHandshake(payload[5:recEnd])
}

// ExtractTLSSNIFromHandshake extracts SNI from a TLS ClientHello handshake message
// (without the 5-byte TLS record header, as carried inside TLS records or QUIC CRYPTO frames).
func ExtractTLSSNIFromHandshake(hs []byte) string {
	if len(hs) < 4 || hs[0] != 0x01 {
		return ""
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	body := hs[4:]
	if hsLen < len(body) {
		body = body[:hsLen]
	}

	// ClientVersion (2) + Random (32)
	pos := 34
	if len(body) < pos+1 {
		return ""
	}
	// Session ID
	sessLen := int(body[pos])
	pos += 1 + sessLen
	if len(body) < pos+2 {
		return ""
	}
	// Cipher Suites
	cipherLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + cipherLen
	if len(body) < pos+1 {
		return ""
	}
	// Compression Methods
	compLen := int(body[pos])
	pos += 1 + compLen
	if len(body) < pos+2 {
		return ""
	}
	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > len(body) {
		extEnd = len(body)
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 2 {
			extData := body[pos : pos+extLen]
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			listEnd := 2 + listLen
			if listEnd > len(extData) {
				listEnd = len(extData)
			}
			ep := 2
			for ep+3 <= listEnd {
				nameType := extData[ep]
				nameLen := int(binary.BigEndian.Uint16(extData[ep+1 : ep+3]))
				ep += 3
				if ep+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					return sanitizeHostname(string(extData[ep : ep+nameLen]))
				}
				ep += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

var httpMethodPrefixes = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("CONNECT "),
	[]byte("HEAD "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
}

// ExtractHTTPHost extracts the Host header from a plain HTTP request payload.
func ExtractHTTPHost(payload []byte) string {
	host, _ := ExtractHTTPInfo(payload)
	return host
}

// ExtractHTTPInfo extracts the target host and whether the request is a proxy CONNECT tunnel.
func ExtractHTTPInfo(payload []byte) (host string, isConnect bool) {
	if len(payload) < 8 {
		return "", false
	}
	matched := false
	for _, p := range httpMethodPrefixes {
		if bytes.HasPrefix(payload, p) {
			matched = true
			if bytes.Equal(p, []byte("CONNECT ")) {
				isConnect = true
			}
			break
		}
	}
	if !matched {
		return "", false
	}

	limit := len(payload)
	if limit > 2048 {
		limit = 2048
	}
	text := string(payload[:limit])
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		line = strings.TrimRight(line, "\r")
		if i == 0 {
			continue
		}
		if line == "" {
			break
		}
		if len(line) >= 5 && strings.EqualFold(line[:5], "Host:") {
			return stripHostPort(strings.TrimSpace(line[5:])), isConnect
		}
	}
	if isConnect && len(lines) > 0 {
		fields := strings.Fields(strings.TrimRight(lines[0], "\r"))
		if len(fields) >= 2 {
			return stripHostPort(fields[1]), true
		}
	}
	return "", isConnect
}

func stripHostPort(host string) string {
	if strings.HasPrefix(host, "[") {
		if idx := strings.Index(host, "]"); idx != -1 {
			host = host[1:idx]
		}
	} else if idx := strings.LastIndex(host, ":"); idx != -1 {
		host = host[:idx]
	}
	return sanitizeHostname(host)
}

// ParseDNS parses a DNS message (query or response) including RFC 1035 name compression.
func ParseDNS(payload []byte) (DNSMessage, bool) {
	if len(payload) < 12 {
		return DNSMessage{}, false
	}
	txID := binary.BigEndian.Uint16(payload[0:2])
	flags := binary.BigEndian.Uint16(payload[2:4])
	qdCount := int(binary.BigEndian.Uint16(payload[4:6]))
	anCount := int(binary.BigEndian.Uint16(payload[6:8]))

	msg := DNSMessage{
		TxID:       txID,
		IsResponse: (flags & 0x8000) != 0,
		RCode:      uint8(flags & 0x000F),
	}

	pos := 12
	for i := 0; i < qdCount; i++ {
		name, nextPos, ok := readDNSName(payload, pos)
		if !ok || nextPos+4 > len(payload) {
			return DNSMessage{}, false
		}
		qType := binary.BigEndian.Uint16(payload[nextPos : nextPos+2])
		pos = nextPos + 4
		if i == 0 {
			msg.QName = sanitizeHostname(name)
			msg.QType = qType
		}
	}

	for i := 0; i < anCount; i++ {
		_, nextPos, ok := readDNSName(payload, pos)
		if !ok || nextPos+10 > len(payload) {
			break
		}
		rrType := binary.BigEndian.Uint16(payload[nextPos : nextPos+2])
		rrClass := binary.BigEndian.Uint16(payload[nextPos+2 : nextPos+4])
		rdLen := int(binary.BigEndian.Uint16(payload[nextPos+8 : nextPos+10]))
		rdataPos := nextPos + 10
		if rdataPos+rdLen > len(payload) {
			break
		}
		if rrType == 1 && rrClass == 1 && rdLen == 4 {
			ip := make(net.IP, 4)
			copy(ip, payload[rdataPos:rdataPos+4])
			msg.Answers = append(msg.Answers, ip)
		}
		pos = rdataPos + rdLen
	}

	return msg, true
}

func readDNSName(msg []byte, offset int) (string, int, bool) {
	if offset < 0 || offset >= len(msg) {
		return "", 0, false
	}
	var labels []string
	cur := offset
	nextOffset := 0
	jumped := false

	for jumps := 0; jumps < 16; jumps++ {
		if cur >= len(msg) {
			return "", 0, false
		}
		length := int(msg[cur])
		if length == 0 {
			if !jumped {
				nextOffset = cur + 1
			}
			return strings.Join(labels, "."), nextOffset, true
		}
		if (length & 0xC0) == 0xC0 {
			if cur+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(length&0x3F)<<8 | int(msg[cur+1])
			if !jumped {
				nextOffset = cur + 2
				jumped = true
			}
			cur = ptr
			continue
		}
		if (length & 0xC0) != 0 {
			return "", 0, false
		}
		cur++
		if cur+length > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[cur:cur+length]))
		cur += length
	}
	return "", 0, false
}

func sanitizeHostname(s string) string {
	s = strings.TrimSpace(strings.TrimSuffix(s, "."))
	if len(s) == 0 || len(s) > 255 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f {
			return ""
		}
	}
	return s
}
