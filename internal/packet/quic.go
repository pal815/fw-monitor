package packet

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

const (
	QUICVersion1 uint32 = 0x00000001
	QUICVersion2 uint32 = 0x6b3343cf
)

var (
	quicV1Salt = []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
		0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
		0xcc, 0xbb, 0x7f, 0x0a,
	}
	quicV2Salt = []byte{
		0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb,
		0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
		0xf9, 0xbd, 0x2e, 0xd9,
	}
)

// QUICCryptoFrame represents a decrypted CRYPTO frame inside a QUIC Initial packet.
type QUICCryptoFrame struct {
	Offset uint64
	Data   []byte
}

// QUICInitialInfo holds decrypted CRYPTO payload frames from a QUIC Initial packet.
type QUICInitialInfo struct {
	Version      uint32
	DCID         []byte
	CryptoOffset uint64
	CryptoData   []byte
	CryptoFrames []QUICCryptoFrame
}

type quicInitialKeys struct {
	clientSecret []byte
	key          []byte
	iv           []byte
	hp           []byte
}

func deriveQUICInitialKeys(version uint32, dcid []byte) (quicInitialKeys, bool) {
	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	switch version {
	case QUICVersion1:
		salt = quicV1Salt
		keyLabel = "quic key"
		ivLabel = "quic iv"
		hpLabel = "quic hp"
	case QUICVersion2:
		salt = quicV2Salt
		keyLabel = "quicv2 key"
		ivLabel = "quicv2 iv"
		hpLabel = "quicv2 hp"
	default:
		return quicInitialKeys{}, false
	}

	initialSecret := hkdfExtractSHA256(salt, dcid)
	clientSecret := hkdfExpandLabelSHA256(initialSecret, "client in", nil, 32)
	return quicInitialKeys{
		clientSecret: clientSecret,
		key:          hkdfExpandLabelSHA256(clientSecret, keyLabel, nil, 16),
		iv:           hkdfExpandLabelSHA256(clientSecret, ivLabel, nil, 12),
		hp:           hkdfExpandLabelSHA256(clientSecret, hpLabel, nil, 16),
	}, true
}

func hkdfExtractSHA256(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpandLabelSHA256(secret []byte, label string, context []byte, length int) []byte {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 4+len(fullLabel)+len(context))
	info = append(info, byte(length>>8), byte(length), byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdfExpandSHA256(secret, info, length)
}

func hkdfExpandSHA256(prk, info []byte, length int) []byte {
	out := make([]byte, 0, length)
	var prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(sha256.New, prk)
		_, _ = mac.Write(prev)
		_, _ = mac.Write(info)
		_, _ = mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

func readQUICVarint(b []byte) (uint64, int, bool) {
	if len(b) < 1 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	n := 1 << prefix
	if len(b) < n {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3F)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, true
}

// DecryptQUICInitial decrypts a QUIC v1 or v2 Initial packet and extracts its CRYPTO frames.
func DecryptQUICInitial(pkt []byte) (QUICInitialInfo, bool) {
	if len(pkt) < 24 {
		return QUICInitialInfo{}, false
	}
	// Long header form (bit 7) + fixed bit (bit 6).
	if (pkt[0] & 0xC0) != 0xC0 {
		return QUICInitialInfo{}, false
	}
	version := binary.BigEndian.Uint32(pkt[1:5])
	pktType := (pkt[0] >> 4) & 0x03
	switch version {
	case QUICVersion1:
		if pktType != 0 {
			return QUICInitialInfo{}, false
		}
	case QUICVersion2:
		if pktType != 1 {
			return QUICInitialInfo{}, false
		}
	default:
		return QUICInitialInfo{}, false
	}

	pos := 5
	dcidLen := int(pkt[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen >= len(pkt) {
		return QUICInitialInfo{}, false
	}
	dcid := make([]byte, dcidLen)
	copy(dcid, pkt[pos:pos+dcidLen])
	pos += dcidLen

	scidLen := int(pkt[pos])
	pos++
	if scidLen > 20 || pos+scidLen >= len(pkt) {
		return QUICInitialInfo{}, false
	}
	pos += scidLen

	tokenLen, n, ok := readQUICVarint(pkt[pos:])
	if !ok {
		return QUICInitialInfo{}, false
	}
	pos += n
	if tokenLen > uint64(len(pkt)-pos) {
		return QUICInitialInfo{}, false
	}
	pos += int(tokenLen)

	payloadLen, n, ok := readQUICVarint(pkt[pos:])
	if !ok || payloadLen < 20 {
		return QUICInitialInfo{}, false
	}
	pos += n

	pnOffset := pos
	if uint64(pnOffset)+payloadLen > uint64(len(pkt)) {
		return QUICInitialInfo{}, false
	}
	if pnOffset+20 > len(pkt) {
		return QUICInitialInfo{}, false
	}

	keys, ok := deriveQUICInitialKeys(version, dcid)
	if !ok {
		return QUICInitialInfo{}, false
	}

	hpBlock, err := aes.NewCipher(keys.hp)
	if err != nil {
		return QUICInitialInfo{}, false
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])

	firstByte := pkt[0] ^ (mask[0] & 0x0F)
	pnLen := int(firstByte&0x03) + 1
	if pnLen < 1 || pnLen > 4 || uint64(pnLen)+16 > payloadLen {
		return QUICInitialInfo{}, false
	}

	aad := make([]byte, pnOffset+pnLen)
	copy(aad, pkt[:pnOffset+pnLen])
	aad[0] = firstByte
	for i := 0; i < pnLen; i++ {
		aad[pnOffset+i] ^= mask[1+i]
	}

	var nonce [12]byte
	copy(nonce[:], keys.iv)
	for i := 0; i < pnLen; i++ {
		nonce[12-pnLen+i] ^= aad[pnOffset+i]
	}

	aeadBlock, err := aes.NewCipher(keys.key)
	if err != nil {
		return QUICInitialInfo{}, false
	}
	gcm, err := cipher.NewGCM(aeadBlock)
	if err != nil {
		return QUICInitialInfo{}, false
	}

	ctEnd := pnOffset + int(payloadLen)
	plaintext, err := gcm.Open(nil, nonce[:], pkt[pnOffset+pnLen:ctEnd], aad)
	if err != nil {
		return QUICInitialInfo{}, false
	}

	frames := parseQUICCryptoFrames(plaintext)
	if len(frames) == 0 {
		return QUICInitialInfo{}, false
	}

	return QUICInitialInfo{
		Version:      version,
		DCID:         dcid,
		CryptoOffset: frames[0].Offset,
		CryptoData:   frames[0].Data,
		CryptoFrames: frames,
	}, true
}

func parseQUICCryptoFrames(plaintext []byte) []QUICCryptoFrame {
	var frames []QUICCryptoFrame
	pos := 0
	for pos < len(plaintext) {
		ftype, n, ok := readQUICVarint(plaintext[pos:])
		if !ok {
			break
		}
		pos += n
		switch ftype {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x06: // CRYPTO
			off, n1, ok1 := readQUICVarint(plaintext[pos:])
			if !ok1 {
				return frames
			}
			pos += n1
			length, n2, ok2 := readQUICVarint(plaintext[pos:])
			if !ok2 || length > uint64(len(plaintext)-pos-n2) {
				return frames
			}
			pos += n2
			data := make([]byte, int(length))
			copy(data, plaintext[pos:pos+int(length)])
			pos += int(length)
			frames = append(frames, QUICCryptoFrame{
				Offset: off,
				Data:   data,
			})
		default:
			return frames
		}
	}
	return frames
}

// ExtractQUICInitialSNI decrypts a QUIC Initial packet and tries to extract TLS SNI
// directly if offset 0 carries enough of the ClientHello.
func ExtractQUICInitialSNI(pkt []byte) (sni string, dcidKey string, frames []QUICCryptoFrame, ok bool) {
	info, ok := DecryptQUICInitial(pkt)
	if !ok {
		return "", "", nil, false
	}
	dcidKey = hex.EncodeToString(info.DCID)
	for _, fr := range info.CryptoFrames {
		if fr.Offset == 0 {
			sni = ExtractTLSSNIFromHandshake(fr.Data)
			break
		}
	}
	return sni, dcidKey, info.CryptoFrames, true
}
