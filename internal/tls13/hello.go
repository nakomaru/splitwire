package tls13

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"math/big"
)

// Cipher suites, groups, versions and extensions, by their registered
// numbers.
const (
	aes128GCM        uint16 = 0x1301
	aes256GCM        uint16 = 0x1302
	chacha20Poly1305 uint16 = 0x1303

	groupX25519   uint16 = 29
	groupP256     uint16 = 23
	groupP384     uint16 = 24
	groupX25519ML uint16 = 0x11ec

	version12 uint16 = 0x0303
	version13 uint16 = 0x0304

	extServerName        uint16 = 0
	extStatusRequest     uint16 = 5
	extGroups            uint16 = 10
	extPointFormats      uint16 = 11
	extSignatures        uint16 = 13
	extALPN              uint16 = 16
	extSCT               uint16 = 18
	extMasterSecret      uint16 = 23
	extCompressCert      uint16 = 27
	extSessionTicket     uint16 = 35
	extSupportedVersions uint16 = 43
	extCookie            uint16 = 44
	extPSKModes          uint16 = 45
	extKeyShare          uint16 = 51
	extTrustAnchors      uint16 = 0xca34
	extALPS              uint16 = 17613
	extECH               uint16 = 0xfe0d
	extRenegotiation     uint16 = 0xff01
)

// SessionIDOffset is where the 32 bytes of the session ID start in a
// ClientHello.
const SessionIDOffset = 39

// hello is a ClientHello that can be written again after the server asks
// for another key share.
//
// It is laid out as Chrome 155 lays out its own, so that the connection
// looks like a browser's: the same values in the same places, and the
// extensions in a random order.
type hello struct {
	random     [32]byte
	sessionID  [32]byte
	extensions []extension
	grease     [6]uint16

	x25519 *ecdh.PrivateKey
	hybrid struct {
		ecdh *ecdh.PrivateKey
		kem  *mlkem.DecapsulationKey768
	}
	retry  *ecdh.PrivateKey
	cookie []byte
}

type extension struct {
	id   uint16
	body []byte
}

// Places that take a reserved value, which keeps servers tolerant of what
// they do not know.
const (
	greaseCipher = iota
	greaseGroup
	greaseVersion
	greaseSignature
	greaseFirst
	greaseLast
)

var chromeCiphers = []uint16{aes128GCM, aes256GCM, chacha20Poly1305,
	0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}

var chromeSignatures = []uint16{0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}

// chromeAnchors are the certificate authorities Chrome names.
var chromeAnchors = func() (b []byte) {
	add := func(prefix string, last ...byte) {
		for _, l := range last {
			b = append(b, byte(len(prefix)+1))
			b = append(append(b, prefix...), l)
		}
	}
	add("\x82\xdf\x13\x02", 0x01, 0x06, 0x0d, 0x0e, 0x0f, 0x12, 0x13, 0x14)
	add("\x83\x9a\x64\x8c\x9b\x2d\x01", 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x12, 0x13)
	add("\xd6\x79\x09", 0x01, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0a, 0x0b, 0x0c, 0x0d, 0x0f)
	return b
}()

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func randomBelow(n int) int {
	v, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
	return int(v.Int64())
}

func u16s(v ...uint16) []byte {
	b := make([]byte, 0, 2*len(v))
	for _, x := range v {
		b = binary.BigEndian.AppendUint16(b, x)
	}
	return b
}

// with8 and with16 put the length of b in front of it.
func with8(b []byte) []byte  { return append([]byte{byte(len(b))}, b...) }
func with16(b []byte) []byte { return append(u16s(uint16(len(b))), b...) }

func newHello(serverName string, alpn []string) (*hello, error) {
	h := new(hello)
	rand.Read(h.random[:])
	rand.Read(h.sessionID[:])
	for i := range h.grease {
		n := byte(randomBelow(16))<<4 | 0x0a
		h.grease[i] = uint16(n)<<8 | uint16(n)
	}
	if h.grease[greaseLast] == h.grease[greaseFirst] {
		h.grease[greaseLast] ^= 0x1010
	}
	var err error
	if h.x25519, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	if h.hybrid.ecdh, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	if h.hybrid.kem, err = mlkem.GenerateKey768(); err != nil {
		return nil, err
	}

	var protocols []byte
	for _, p := range alpn {
		protocols = append(protocols, with8([]byte(p))...)
	}
	h.extensions = []extension{
		{extMasterSecret, nil},
		{extRenegotiation, []byte{0}},
		{extGroups, with16(u16s(h.grease[greaseGroup], groupX25519ML, groupX25519, groupP256, groupP384))},
		{extPointFormats, []byte{1, 0}},
		{extSessionTicket, nil},
		{extStatusRequest, []byte{1, 0, 0, 0, 0}},
		{extSignatures, with16(append(u16s(h.grease[greaseSignature]), u16s(chromeSignatures...)...))},
		{extSCT, nil},
		{extKeyShare, nil}, // filled in by marshal
		{extPSKModes, []byte{1, 1}},
		{extSupportedVersions, with8(u16s(h.grease[greaseVersion], version13, version12))},
		{extCompressCert, []byte{2, 0, 2}},
		{extTrustAnchors, with16(chromeAnchors)},
		{extECH, greaseECH()},
	}
	if serverName != "" {
		h.extensions = append(h.extensions, extension{extServerName, with16(append([]byte{0}, with16([]byte(serverName))...))})
	}
	if len(alpn) > 0 {
		h.extensions = append(h.extensions, extension{extALPN, with16(protocols)})
		if alpn[0] == "h2" {
			h.extensions = append(h.extensions, extension{extALPS, with16(with8([]byte("h2")))})
		}
	}
	for i := len(h.extensions) - 1; i > 0; i-- {
		j := randomBelow(i + 1)
		h.extensions[i], h.extensions[j] = h.extensions[j], h.extensions[i]
	}
	return h, nil
}

// greaseECH is what a browser sends in place of an encrypted ClientHello
// when it knows no key for the server.
func greaseECH() []byte {
	b := []byte{0, 0, 1, 0, 1, byte(randomBelow(256))}
	b = append(b, with16(random(32))...)
	return append(b, with16(random(144+32*randomBelow(4)))...)
}

func (h *hello) keyShares() []byte {
	if h.retry != nil {
		group := groupP256
		if h.retry.Curve() == ecdh.P384() {
			group = groupP384
		}
		return with16(append(u16s(group), with16(h.retry.PublicKey().Bytes())...))
	}
	b := append(u16s(h.grease[greaseGroup]), 0, 1, 0)
	b = append(append(b, u16s(groupX25519ML)...), with16(append(h.hybrid.kem.EncapsulationKey().Bytes(), h.hybrid.ecdh.PublicKey().Bytes()...))...)
	b = append(append(b, u16s(groupX25519)...), with16(h.x25519.PublicKey().Bytes())...)
	return with16(b)
}

// marshal returns the handshake message.
func (h *hello) marshal() []byte {
	var ext []byte
	add := func(id uint16, body []byte) { ext = append(append(ext, u16s(id)...), with16(body)...) }
	add(h.grease[greaseFirst], nil)
	for _, e := range h.extensions {
		if e.id == extKeyShare {
			e.body = h.keyShares()
		}
		add(e.id, e.body)
	}
	if h.cookie != nil {
		add(extCookie, with16(h.cookie))
	}
	add(h.grease[greaseLast], []byte{0})

	b := append([]byte{typeClientHello, 0, 0, 0}, u16s(version12)...)
	b = append(b, h.random[:]...)
	b = append(b, with8(h.sessionID[:])...)
	b = append(b, with16(append(u16s(h.grease[greaseCipher]), u16s(chromeCiphers...)...))...)
	b = append(b, 1, 0)
	b = append(b, with16(ext)...)
	putLength(b)
	return b
}

// putLength fills in the length of the handshake message m.
func putLength(m []byte) {
	n := len(m) - 4
	m[1], m[2], m[3] = byte(n>>16), byte(n>>8), byte(n)
}
