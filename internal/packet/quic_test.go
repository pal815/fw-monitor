package packet

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestRFC9001AppendixA1KeyDerivation(t *testing.T) {
	// Exact test vector from RFC 9001 Appendix A.1
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	keys, ok := deriveQUICInitialKeys(QUICVersion1, dcid)
	if !ok {
		t.Fatal("deriveQUICInitialKeys failed")
	}

	wantClientSecret, _ := hex.DecodeString("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
	wantKey, _ := hex.DecodeString("1f369613dd76d5467730efcbe3b1a22d")
	wantIV, _ := hex.DecodeString("fa044b2f42a3fd3b46fb255c")
	wantHP, _ := hex.DecodeString("9f50449e04a0e810283a1e9933adedd2")

	if !bytes.Equal(keys.clientSecret, wantClientSecret) {
		t.Fatalf("client_initial_secret = %x, want %x", keys.clientSecret, wantClientSecret)
	}
	if !bytes.Equal(keys.key, wantKey) {
		t.Fatalf("key = %x, want %x", keys.key, wantKey)
	}
	if !bytes.Equal(keys.iv, wantIV) {
		t.Fatalf("iv = %x, want %x", keys.iv, wantIV)
	}
	if !bytes.Equal(keys.hp, wantHP) {
		t.Fatalf("hp = %x, want %x", keys.hp, wantHP)
	}
}

func appendQUICVarint(dst []byte, v uint64) []byte {
	switch {
	case v <= 0x3F:
		return append(dst, byte(v))
	case v <= 0x3FFF:
		return append(dst, byte(0x40|(v>>8)), byte(v))
	default:
		return append(dst, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	}
}

// BuildTestQUICInitial encrypts a synthetic QUIC v1 or v2 Initial packet carrying a CRYPTO frame.
func BuildTestQUICInitial(version uint32, dcid []byte, pn uint32, cryptoOffset uint64, cryptoData []byte) []byte {
	// Build plaintext: CRYPTO frame + PADDING to ensure >= 20 bytes after pnOffset
	var pt []byte
	pt = append(pt, 0x06)
	pt = appendQUICVarint(pt, cryptoOffset)
	pt = appendQUICVarint(pt, uint64(len(cryptoData)))
	pt = append(pt, cryptoData...)
	for len(pt) < 24 {
		pt = append(pt, 0x00)
	}

	keys, _ := deriveQUICInitialKeys(version, dcid)
	pnBytes := []byte{byte(pn >> 8), byte(pn)} // 2-byte PN
	pnLen := len(pnBytes)

	var firstByte byte = 0xC0 | byte(pnLen-1)
	if version == QUICVersion2 {
		firstByte |= 0x10
	}

	var hdr []byte
	hdr = append(hdr, firstByte)
	var verBuf [4]byte
	binary.BigEndian.PutUint32(verBuf[:], version)
	hdr = append(hdr, verBuf[:]...)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0) // SCID len
	hdr = append(hdr, 0) // Token len
	payloadLen := uint64(pnLen + len(pt) + 16)
	hdr = appendQUICVarint(hdr, payloadLen)
	pnOffset := len(hdr)
	hdr = append(hdr, pnBytes...)

	var nonce [12]byte
	copy(nonce[:], keys.iv)
	for i := 0; i < pnLen; i++ {
		nonce[12-pnLen+i] ^= pnBytes[i]
	}

	block, _ := aes.NewCipher(keys.key)
	gcm, _ := cipher.NewGCM(block)
	ct := gcm.Seal(nil, nonce[:], pt, hdr)

	pkt := make([]byte, len(hdr)+len(ct))
	copy(pkt, hdr)
	copy(pkt[len(hdr):], ct)

	// Apply header protection
	hpBlock, _ := aes.NewCipher(keys.hp)
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0F
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt
}

func TestDecryptQUICInitialV1V2AndSplitClientHello(t *testing.T) {
	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	tlsRec := BuildTLSClientHelloForTest("edge-quic.example.com")
	hs := tlsRec[5:]

	// QUIC v1 single packet
	pktV1 := BuildTestQUICInitial(QUICVersion1, dcid, 1, 0, hs)
	sni, dcidKey, _, ok := ExtractQUICInitialSNI(pktV1)
	if !ok || sni != "edge-quic.example.com" || dcidKey != "1122334455667788" {
		t.Fatalf("QUIC v1 SNI failed: ok=%v sni=%q dcid=%q", ok, sni, dcidKey)
	}

	// QUIC v2 single packet
	pktV2 := BuildTestQUICInitial(QUICVersion2, dcid, 2, 0, hs)
	sni2, _, _, ok2 := ExtractQUICInitialSNI(pktV2)
	if !ok2 || sni2 != "edge-quic.example.com" {
		t.Fatalf("QUIC v2 SNI failed: ok=%v sni=%q", ok2, sni2)
	}

	// Simulated large post-quantum ClientHello (>1500B) split across 2 QUIC CRYPTO frames
	bigHello := buildLargeTestHandshake("pq-chrome.example.org", 1200)
	splitAt := 1100
	p1 := BuildTestQUICInitial(QUICVersion1, dcid, 1, 0, bigHello[:splitAt])
	p2 := BuildTestQUICInitial(QUICVersion1, dcid, 2, uint64(splitAt), bigHello[splitAt:])

	info1, ok1 := DecryptQUICInitial(p1)
	info2, ok2 := DecryptQUICInitial(p2)
	if !ok1 || !ok2 {
		t.Fatalf("decrypt split packets failed: ok1=%v ok2=%v", ok1, ok2)
	}
	reassembled := make([]byte, len(bigHello))
	copy(reassembled[info1.CryptoOffset:], info1.CryptoData)
	copy(reassembled[info2.CryptoOffset:], info2.CryptoData)
	if got := ExtractTLSSNIFromHandshake(reassembled); got != "pq-chrome.example.org" {
		t.Fatalf("reassembled QUIC SNI = %q, want pq-chrome.example.org", got)
	}

	// Malformed / short packets must fail safely
	if _, ok := DecryptQUICInitial([]byte{0xC0, 0, 0, 0, 1}); ok {
		t.Fatal("expected short packet to fail")
	}
	if _, ok := DecryptQUICInitial(make([]byte, 64)); ok {
		t.Fatal("expected zero packet to fail")
	}
}

func buildLargeTestHandshake(serverName string, keySharePadLen int) []byte {
	nameBytes := []byte(serverName)
	sniEntryLen := 1 + 2 + len(nameBytes)
	sniListLen := 2 + sniEntryLen
	sniExtLen := 2 + 2 + sniListLen

	ksExtLen := 2 + 2 + keySharePadLen // synthetic key_share padding before SNI
	extTotalLen := ksExtLen + sniExtLen

	bodyLen := 2 + 32 + 1 + 4 + 2 + 2 + extTotalLen
	hs := make([]byte, 4+bodyLen)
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

	binary.BigEndian.PutUint16(body[pos:pos+2], uint16(extTotalLen))
	pos += 2

	// Extension 1: key_share (0x0033)
	binary.BigEndian.PutUint16(body[pos:pos+2], 0x0033)
	binary.BigEndian.PutUint16(body[pos+2:pos+4], uint16(keySharePadLen))
	pos += 4 + keySharePadLen

	// Extension 2: SNI (0x0000)
	binary.BigEndian.PutUint16(body[pos:pos+2], 0x0000)
	binary.BigEndian.PutUint16(body[pos+2:pos+4], uint16(sniListLen))
	pos += 4
	binary.BigEndian.PutUint16(body[pos:pos+2], uint16(sniEntryLen))
	pos += 2
	body[pos] = 0x00
	binary.BigEndian.PutUint16(body[pos+1:pos+3], uint16(len(nameBytes)))
	copy(body[pos+3:], nameBytes)
	return hs
}
