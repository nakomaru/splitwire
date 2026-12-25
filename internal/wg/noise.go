// Package wg speaks the WireGuard protocol: it carries IP packets to and
// from peers over UDP. It implements the whitepaper, and can disguise its
// messages the way AmneziaWG does.
package wg

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

// KeySize is the size of every WireGuard key.
const KeySize = 32

// Key is a public, private or preshared key.
type Key [KeySize]byte

// ParseKey reads a key in base64.
func ParseKey(s string) (Key, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != KeySize {
		return Key{}, errors.New("wg: a key is 32 bytes in base64")
	}
	return Key(b), nil
}

func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// NewPrivateKey generates a private key.
func NewPrivateKey() Key {
	var k Key
	rand.Read(k[:])
	k[0] &= 248
	k[31] = k[31]&127 | 64
	return k
}

// Public is the public key of the private key k.
func (k Key) Public() Key {
	p, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		return Key{}
	}
	return Key(p.PublicKey().Bytes())
}

// shared is the Diffie-Hellman result of the private key k and pub. It
// fails for the few public keys that yield zero with every private key.
func (k *Key) shared(pub *Key) (Key, error) {
	priv, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		return Key{}, err
	}
	p, err := ecdh.X25519().NewPublicKey(pub[:])
	if err != nil {
		return Key{}, err
	}
	s, err := priv.ECDH(p)
	if err != nil {
		return Key{}, err
	}
	return Key(s), nil
}

const (
	construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	identifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	labelMAC1    = "mac1----"
	labelCookie  = "cookie--"
)

// Message types and sizes.
const (
	typeInitiation = 1
	typeResponse   = 2
	typeCookie     = 3
	typeTransport  = 4

	initiationSize  = 148
	responseSize    = 92
	cookieSize      = 64
	transportHeader = 16
	tagSize         = chacha20poly1305.Overhead
	timestampSize   = 12
)

type digest = [blake2s.Size]byte

var (
	firstChain = blake2s.Sum256([]byte(construction))
	firstHash  = hash2(firstChain[:], []byte(identifier))
	zeroNonce  [chacha20poly1305.NonceSize]byte
)

func hash2(a, b []byte) digest {
	h, _ := blake2s.New256(nil)
	h.Write(a)
	h.Write(b)
	return digest(h.Sum(nil))
}

func mac(key, msg []byte) [16]byte {
	h, _ := blake2s.New128(key)
	h.Write(msg)
	return [16]byte(h.Sum(nil))
}

func newHash() hash.Hash {
	h, _ := blake2s.New256(nil)
	return h
}

// kdf derives n keys from the chaining key and input (HKDF).
func kdf(chain *digest, input []byte, n int) (out [3]digest) {
	h := hmac.New(newHash, chain[:])
	h.Write(input)
	prk := h.Sum(nil)
	var prev []byte
	for i := range n {
		h = hmac.New(newHash, prk)
		h.Write(prev)
		h.Write([]byte{byte(i + 1)})
		out[i] = digest(h.Sum(nil))
		prev = out[i][:]
	}
	return out
}

// tai64n encodes t as WireGuard's timestamps do. Peers only compare them,
// and only their order counts, so the time is rounded to about 16 ms and
// does not serve as a clock.
func tai64n(t time.Time) (b [timestampSize]byte) {
	binary.BigEndian.PutUint64(b[:], 0x400000000000000a+uint64(t.Unix()))
	binary.BigEndian.PutUint32(b[8:], uint32(t.Nanosecond())&^(1<<24-1))
	return b
}

// symmetric is the state that both sides' transcripts share.
type symmetric struct {
	chain, hash digest
}

func (s *symmetric) mix(b []byte) { s.hash = hash2(s.hash[:], b) }

func (s *symmetric) mixChain(input []byte) { s.chain = kdf(&s.chain, input, 1)[0] }

// mixKey absorbs input and returns the cipher for the next field.
func (s *symmetric) mixKey(input []byte) cipher.AEAD {
	k := kdf(&s.chain, input, 2)
	s.chain = k[0]
	a, _ := chacha20poly1305.New(k[1][:])
	return a
}

func (s *symmetric) mixPSK(psk *Key) cipher.AEAD {
	k := kdf(&s.chain, psk[:], 3)
	s.chain = k[0]
	s.mix(k[1][:])
	a, _ := chacha20poly1305.New(k[2][:])
	return a
}

// seal appends plain, encrypted, to dst and absorbs the ciphertext.
func (s *symmetric) seal(a cipher.AEAD, dst, plain []byte) []byte {
	at := len(dst)
	dst = a.Seal(dst, zeroNonce[:], plain, s.hash[:])
	s.mix(dst[at:])
	return dst
}

func (s *symmetric) open(a cipher.AEAD, sealed []byte) ([]byte, error) {
	plain, err := a.Open(nil, zeroNonce[:], sealed, s.hash[:])
	if err != nil {
		return nil, err
	}
	s.mix(sealed)
	return plain, nil
}

// identity is what a device keeps ready for handshakes.
type identity struct {
	private, public Key
	macKey          digest // checks MAC1 of messages to this device
}

func newIdentity(private Key) *identity {
	pub := private.Public()
	return &identity{private: private, public: pub, macKey: hash2([]byte(labelMAC1), pub[:])}
}

// remote is what a device keeps ready for one peer's handshakes.
type remote struct {
	public, psk Key
	static      Key // the shared secret of the two static keys
	macKey      digest
	cookieKey   digest
}

func newRemote(id *identity, public, psk Key) (*remote, error) {
	s, err := id.private.shared(&public)
	if err != nil {
		return nil, errors.New("wg: the peer's public key is not usable")
	}
	return &remote{
		public: public, psk: psk, static: s,
		macKey:    hash2([]byte(labelMAC1), public[:]),
		cookieKey: hash2([]byte(labelCookie), public[:]),
	}, nil
}

// handshake is the state of one side between its first and last message.
type handshake struct {
	symmetric
	ephemeral       Key // this side's private one
	theirEphemeral  Key
	local, remoteID uint32
}

// initiate writes the message that opens a handshake, all but its MACs.
func (h *handshake) initiate(id *identity, r *remote, local uint32, now time.Time) ([]byte, error) {
	h.chain, h.hash, h.local = firstChain, firstHash, local
	h.mix(r.public[:])
	h.ephemeral = NewPrivateKey()
	eph := h.ephemeral.Public()
	b := make([]byte, 8, initiationSize)
	b[0] = typeInitiation
	binary.LittleEndian.PutUint32(b[4:], local)
	b = append(b, eph[:]...)
	h.mixChain(eph[:])
	h.mix(eph[:])
	es, err := h.ephemeral.shared(&r.public)
	if err != nil {
		return nil, err
	}
	b = h.seal(h.mixKey(es[:]), b, id.public[:])
	ts := tai64n(now)
	b = h.seal(h.mixKey(r.static[:]), b, ts[:])
	return b[:initiationSize], nil
}

var errHandshake = errors.New("wg: bad handshake message")

// readInitiation processes a handshake's first message up to the sender's
// identity, which find turns into its remote.
func (h *handshake) readInitiation(id *identity, b []byte, find func(Key) *remote) (*remote, [timestampSize]byte, error) {
	var ts [timestampSize]byte
	h.chain, h.hash = firstChain, firstHash
	h.mix(id.public[:])
	h.remoteID = binary.LittleEndian.Uint32(b[4:])
	h.theirEphemeral = Key(b[8:40])
	h.mixChain(h.theirEphemeral[:])
	h.mix(h.theirEphemeral[:])
	es, err := id.private.shared(&h.theirEphemeral)
	if err != nil {
		return nil, ts, errHandshake
	}
	static, err := h.open(h.mixKey(es[:]), b[40:88])
	if err != nil {
		return nil, ts, errHandshake
	}
	r := find(Key(static))
	if r == nil {
		return nil, ts, errHandshake
	}
	plain, err := h.open(h.mixKey(r.static[:]), b[88:116])
	if err != nil {
		return nil, ts, errHandshake
	}
	return r, [timestampSize]byte(plain), nil
}

// respond writes the answer to the initiation h has read, all but its MACs.
func (h *handshake) respond(r *remote, local uint32) ([]byte, error) {
	h.local = local
	h.ephemeral = NewPrivateKey()
	eph := h.ephemeral.Public()
	b := make([]byte, 12, responseSize)
	b[0] = typeResponse
	binary.LittleEndian.PutUint32(b[4:], local)
	binary.LittleEndian.PutUint32(b[8:], h.remoteID)
	b = append(b, eph[:]...)
	h.mixChain(eph[:])
	h.mix(eph[:])
	ee, err := h.ephemeral.shared(&h.theirEphemeral)
	if err != nil {
		return nil, err
	}
	h.mixChain(ee[:])
	se, err := h.ephemeral.shared(&r.public)
	if err != nil {
		return nil, err
	}
	h.mixChain(se[:])
	b = h.seal(h.mixPSK(&r.psk), b, nil)
	return b[:responseSize], nil
}

// readResponse completes the handshake that initiate opened. It leaves h
// unchanged when the message is bad.
func (h *handshake) readResponse(id *identity, r *remote, b []byte) error {
	n := *h
	n.remoteID = binary.LittleEndian.Uint32(b[4:])
	eph := Key(b[12:44])
	n.mixChain(eph[:])
	n.mix(eph[:])
	ee, err := n.ephemeral.shared(&eph)
	if err != nil {
		return errHandshake
	}
	n.mixChain(ee[:])
	se, err := id.private.shared(&eph)
	if err != nil {
		return errHandshake
	}
	n.mixChain(se[:])
	if _, err := n.open(n.mixPSK(&r.psk), b[44:60]); err != nil {
		return errHandshake
	}
	*h = n
	return nil
}

// keys derives the transport ciphers.
func (h *handshake) keys(initiator bool) (send, receive cipher.AEAD) {
	k := kdf(&h.chain, nil, 2)
	if !initiator {
		k[0], k[1] = k[1], k[0]
	}
	send, _ = chacha20poly1305.New(k[0][:])
	receive, _ = chacha20poly1305.New(k[1][:])
	return send, receive
}

// addMACs completes a handshake message to r. cookie, when not nil, proves
// that this side receives at its address.
func addMACs(b []byte, r *remote, cookie *[16]byte) (mac1 [16]byte) {
	at := len(b) - 32
	mac1 = mac(r.macKey[:], b[:at])
	copy(b[at:], mac1[:])
	clear(b[at+16:])
	if cookie != nil {
		m := mac(cookie[:], b[:at+16])
		copy(b[at+16:], m[:])
	}
	return mac1
}

func (id *identity) checkMAC1(b []byte) bool {
	at := len(b) - 32
	m := mac(id.macKey[:], b[:at])
	return subtle.ConstantTimeCompare(m[:], b[at:at+16]) == 1
}

// openCookie reads the cookie in a cookie reply to a message with mac1.
func openCookie(b []byte, r *remote, mac1 *[16]byte) (c [16]byte, err error) {
	a, err := chacha20poly1305.NewX(r.cookieKey[:])
	if err != nil {
		return c, err
	}
	plain, err := a.Open(nil, b[8:32], b[32:cookieSize], mac1[:])
	if err != nil {
		return c, err
	}
	return [16]byte(plain), nil
}
