package tls13

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"

	"golang.org/x/crypto/chacha20poly1305"
)

// suite is a cipher suite of TLS 1.3.
type suite struct {
	keyLen int
	hash   func() hash.Hash
	aead   func(key []byte) (cipher.AEAD, error)
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func suiteOf(id uint16) *suite {
	switch id {
	case aes128GCM:
		return &suite{16, sha256.New, gcm}
	case aes256GCM:
		return &suite{32, sha512.New384, gcm}
	case chacha20Poly1305:
		return &suite{32, sha256.New, chacha20poly1305.New}
	}
	return nil
}

func (s *suite) expand(secret []byte, label string, context []byte, n int) []byte {
	info := u16s(uint16(n))
	info = append(info, with8([]byte("tls13 "+label))...)
	info = append(info, with8(context)...)
	b, err := hkdf.Expand(s.hash, secret, string(info), n)
	if err != nil {
		panic(err) // the lengths above are always valid
	}
	return b
}

// derive is Derive-Secret of RFC 8446, given the hash of the transcript.
func (s *suite) derive(secret []byte, label string, transcript []byte) []byte {
	return s.expand(secret, label, transcript, s.hash().Size())
}

func (s *suite) extract(secret, salt []byte) []byte {
	b, err := hkdf.Extract(s.hash, secret, salt)
	if err != nil {
		panic(err)
	}
	return b
}

func (s *suite) finished(secret, transcript []byte) []byte {
	m := hmac.New(s.hash, s.expand(secret, "finished", nil, s.hash().Size()))
	m.Write(transcript)
	return m.Sum(nil)
}

// half is one direction of the record layer.
type half struct {
	suite  *suite
	secret []byte
	aead   cipher.AEAD
	iv     [12]byte
	nonce  [12]byte
	seq    uint64
}

func (h *half) set(s *suite, secret []byte) {
	h.suite, h.secret, h.seq = s, secret, 0
	a, err := s.aead(s.expand(secret, "key", nil, s.keyLen))
	if err != nil {
		panic(err)
	}
	h.aead = a
	copy(h.iv[:], s.expand(secret, "iv", nil, 12))
}

// update moves on to the next key, as a KeyUpdate message asks.
func (h *half) update() { h.set(h.suite, h.suite.derive(h.secret, "traffic upd", nil)) }

func (h *half) next() []byte {
	h.nonce = h.iv
	binary.BigEndian.PutUint64(h.nonce[4:], binary.BigEndian.Uint64(h.nonce[4:])^h.seq)
	h.seq++
	return h.nonce[:]
}

// seal appends a record that holds data.
func (h *half) seal(b []byte, typ byte, data []byte) []byte {
	n := len(data) + 1 + tagLen
	at := len(b)
	b = append(b, typeApplication, 3, 3, byte(n>>8), byte(n))
	b = append(append(b, data...), typ)
	return h.aead.Seal(b[:at+recordHeader], h.next(), b[at+recordHeader:], b[at:at+recordHeader])
}

// open decrypts the record r into dst, which either starts where the
// record's content does or lies apart from it. It returns the content
// without its type and padding.
func (h *half) open(dst, r []byte) ([]byte, byte, error) {
	p, err := h.aead.Open(dst[:0], h.next(), r[recordHeader:], r[:recordHeader])
	if err != nil {
		return nil, 0, fmt.Errorf("%w: a record fails its check", errTLS)
	}
	n := len(p)
	for n > 0 && p[n-1] == 0 {
		n--
	}
	if n == 0 {
		return nil, 0, fmt.Errorf("%w: a record has no type", errTLS)
	}
	return p[:n-1], p[n-1], nil
}
