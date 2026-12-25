package tls13

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"slices"
	"time"

	"github.com/andybalholm/brotli"
)

const maxHandshake = 1 << 18

// Config describes a connection.
type Config struct {
	ServerName string
	// ALPN are the protocols to offer. Browsers offer "h2" and "http/1.1".
	ALPN []string
	// Prepare may change the session ID in the first message, at
	// SessionIDOffset. key belongs to the message's X25519 share.
	Prepare func(hello []byte, key *ecdh.PrivateKey) error
	// Verify judges the server's certificates in place of the system,
	// after the server has proven that it holds the key of leaf, the first.
	Verify func(s *State, leaf *x509.Certificate) error
	// Roots are the authorities to trust; nil means the system's.
	Roots *x509.CertPool
}

type handshake struct {
	c     *Conn
	cfg   *Config
	hello *hello
	suite *suite
	sum   hash.Hash // of the transcript
	buf   []byte
}

// Client performs a handshake over nc. When it fails it leaves nc open, but
// of no further use.
func Client(ctx context.Context, nc net.Conn, cfg Config) (*Conn, error) {
	c := &Conn{Conn: nc}
	if d, ok := ctx.Deadline(); ok {
		nc.SetDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { nc.SetDeadline(time.Unix(1, 0)) })
	h := &handshake{c: c, cfg: &cfg}
	err := h.run()
	if !stop() {
		return nil, context.Cause(ctx)
	}
	if err != nil {
		return nil, err
	}
	nc.SetDeadline(time.Time{})
	return c, nil
}

// message returns the next handshake message.
func (h *handshake) message() ([]byte, error) {
	for {
		if len(h.buf) >= 4 {
			n := 4 + int(h.buf[1])<<16 + int(h.buf[2])<<8 + int(h.buf[3])
			if n > maxHandshake {
				return nil, fmt.Errorf("%w: a handshake message of %d bytes", errTLS, n)
			}
			if len(h.buf) >= n {
				m := h.buf[:n:n]
				h.buf = h.buf[n:]
				return m, nil
			}
		}
		data, typ, err := h.c.next(nil)
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, err
		}
		if typ != typeHandshake {
			return nil, fmt.Errorf("%w: a record of type %d in the handshake", errTLS, typ)
		}
		h.buf = append(slices.Clip(h.buf), data...)
	}
}

func (h *handshake) unexpected(m []byte) error {
	return fmt.Errorf("%w: handshake message %d out of turn", errTLS, m[0])
}

func record(typ byte, version uint16, data []byte) []byte {
	return append(append([]byte{typ}, u16s(version, uint16(len(data)))...), data...)
}

func (h *handshake) run() error {
	var err error
	if h.hello, err = newHello(h.cfg.ServerName, h.cfg.ALPN); err != nil {
		return err
	}
	first := h.hello.marshal()
	if h.cfg.Prepare != nil {
		if err := h.cfg.Prepare(first, h.hello.x25519); err != nil {
			return err
		}
		copy(h.hello.sessionID[:], first[SessionIDOffset:])
	}
	if _, err := h.c.Conn.Write(record(typeHandshake, 0x0301, first)); err != nil {
		return err
	}
	h.c.State.ClientHello = first
	sh, err := h.serverHello()
	if err != nil {
		return err
	}
	if sh.retry {
		h.sum = h.suite.hash()
		// The first hello counts by its hash alone.
		one := h.suite.hash()
		one.Write(first)
		digest := one.Sum(nil)
		h.sum.Write([]byte{typeMessageHash, 0, 0, byte(len(digest))})
		h.sum.Write(digest)
		h.sum.Write(sh.raw)
		if err := h.again(sh); err != nil {
			return err
		}
		suite := sh.suite
		if sh, err = h.serverHello(); err != nil {
			return err
		}
		if sh.retry || sh.suite != suite {
			return fmt.Errorf("%w: the server changes its mind twice", errTLS)
		}
	} else {
		h.sum = h.suite.hash()
		h.sum.Write(first)
	}
	h.sum.Write(sh.raw)
	h.c.State.ServerHello, h.c.State.Suite, h.c.State.Group = sh.raw, sh.suite, sh.group
	shared, err := h.agree(sh)
	if err != nil {
		return err
	}
	return h.finish(shared)
}

type serverHello struct {
	raw          []byte
	suite, group uint16
	share        []byte
	cookie       []byte
	retry        bool
}

// retryRandom marks a ServerHello that asks for another ClientHello.
var retryRandom = []byte{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c}

func (h *handshake) serverHello() (*serverHello, error) {
	m, err := h.message()
	if err != nil {
		return nil, err
	}
	if m[0] != typeServerHello {
		return nil, h.unexpected(m)
	}
	if len(h.buf) > 0 {
		return nil, fmt.Errorf("%w: more follows the hello in its record", errTLS)
	}
	r := reader(m[4:])
	r.skip(2)
	random := r.take(32)
	id := r.vec8()
	s := &serverHello{raw: m, suite: r.u16()}
	r.skip(1)
	exts := r.vec16()
	if r.bad() {
		return nil, fmt.Errorf("%w: a broken hello from the server", errTLS)
	}
	s.retry = bytes.Equal(random, retryRandom)
	var version uint16
	err = exts.extensions(func(id uint16, e reader) error {
		switch id {
		case extSupportedVersions:
			version = e.u16()
		case extKeyShare:
			s.group = e.u16()
			if !s.retry {
				s.share = e.vec16()
			}
		case extCookie:
			s.cookie = e.vec16()
		default:
			return fmt.Errorf("%w: extension %d in the server's hello", errTLS, id)
		}
		if e.bad() || len(e) > 0 {
			return fmt.Errorf("%w: a broken extension %d", errTLS, id)
		}
		return nil
	})
	if version != version13 {
		return nil, fmt.Errorf("%w: the server has no TLS 1.3", errTLS)
	}
	if !bytes.Equal(id, h.hello.sessionID[:]) {
		return nil, fmt.Errorf("%w: the server answers another hello", errTLS)
	}
	if err != nil {
		return nil, err
	}
	if h.suite = suiteOf(s.suite); h.suite == nil {
		return nil, fmt.Errorf("%w: the server picks cipher %#04x", errTLS, s.suite)
	}
	return s, nil
}

// again answers a request for another key share.
func (h *handshake) again(sh *serverHello) error {
	var curve ecdh.Curve
	switch sh.group {
	case groupP256:
		curve = ecdh.P256()
	case groupP384:
		curve = ecdh.P384()
	default:
		return fmt.Errorf("%w: the server asks for group %d", errTLS, sh.group)
	}
	var err error
	if h.hello.retry, err = curve.GenerateKey(rand.Reader); err != nil {
		return err
	}
	h.hello.cookie = sh.cookie
	m := h.hello.marshal()
	h.sum.Write(m)
	_, err = h.c.Conn.Write(append(record(typeCCS, version12, []byte{1}), record(typeHandshake, version12, m)...))
	return err
}

func (h *handshake) agree(sh *serverHello) ([]byte, error) {
	dh := func(k *ecdh.PrivateKey, share []byte) ([]byte, error) {
		p, err := k.Curve().NewPublicKey(share)
		if err != nil {
			return nil, fmt.Errorf("%w: a broken key share", errTLS)
		}
		return k.ECDH(p)
	}
	retry := h.hello.retry
	switch {
	case retry != nil && (sh.group == groupP256 && retry.Curve() == ecdh.P256() || sh.group == groupP384 && retry.Curve() == ecdh.P384()):
		return dh(retry, sh.share)
	case retry != nil:
	case sh.group == groupX25519:
		return dh(h.hello.x25519, sh.share)
	case sh.group == groupX25519ML && len(sh.share) == 1088+32:
		a, err := h.hello.hybrid.kem.Decapsulate(sh.share[:1088])
		if err != nil {
			return nil, err
		}
		b, err := dh(h.hello.hybrid.ecdh, sh.share[1088:])
		if err != nil {
			return nil, err
		}
		return append(a, b...), nil
	}
	return nil, fmt.Errorf("%w: the server picks group %d", errTLS, sh.group)
}

// finish runs the encrypted part of the handshake.
func (h *handshake) finish(shared []byte) error {
	s, c := h.suite, h.c
	size := s.hash().Size()
	zero, none := make([]byte, size), s.hash().Sum(nil)
	early := s.extract(zero, nil)
	secret := s.extract(shared, s.derive(early, "derived", none))
	hello := h.sum.Sum(nil)
	clientSecret, serverSecret := s.derive(secret, "c hs traffic", hello), s.derive(secret, "s hs traffic", hello)
	c.in.set(s, serverSecret)
	c.out.set(s, clientSecret)
	master := s.extract(zero, s.derive(secret, "derived", none))

	m, err := h.message()
	if err != nil {
		return err
	}
	if m[0] != typeExtensions {
		return h.unexpected(m)
	}
	h.sum.Write(m)
	settings := false
	r := reader(m[4:])
	exts := r.vec16()
	if r.bad() {
		return fmt.Errorf("%w: broken extensions", errTLS)
	}
	if err := exts.extensions(func(id uint16, e reader) error {
		switch id {
		case extALPN:
			l := e.vec16()
			c.State.ALPN = string(l.vec8())
			if l.bad() || !slices.Contains(h.cfg.ALPN, c.State.ALPN) {
				return fmt.Errorf("%w: the server picks protocol %q", errTLS, c.State.ALPN)
			}
		case extALPS:
			settings = true
		}
		return nil
	}); err != nil {
		return err
	}

	if m, err = h.message(); err != nil {
		return err
	}
	asked := false
	var askContext []byte
	if m[0] == typeCertificateRequest {
		h.sum.Write(m)
		r := reader(m[4:])
		asked, askContext = true, r.vec8()
		if m, err = h.message(); err != nil {
			return err
		}
	}
	h.sum.Write(m)
	body := m[4:]
	switch m[0] {
	case typeCompressedCert:
		if body, err = decompress(body); err != nil {
			return err
		}
	case typeCertificate:
	default:
		return h.unexpected(m)
	}
	if err := c.State.certificates(body); err != nil {
		return err
	}

	proof := h.sum.Sum(nil)
	if m, err = h.message(); err != nil {
		return err
	}
	if m[0] != typeCertificateVerify {
		return h.unexpected(m)
	}
	h.sum.Write(m)
	leaf, parseErr := x509.ParseCertificate(c.State.Certificates[0])
	if parseErr != nil {
		return fmt.Errorf("%w: the server's certificate: %v", errTLS, parseErr)
	}
	if err := checkProof(leaf, m[4:], proof); err != nil {
		return err
	}
	if err := h.judge(leaf); err != nil {
		return err
	}

	want := s.finished(serverSecret, h.sum.Sum(nil))
	if m, err = h.message(); err != nil {
		return err
	}
	if m[0] != typeFinished {
		return h.unexpected(m)
	}
	if !hmac.Equal(m[4:], want) {
		return fmt.Errorf("%w: the handshake was changed on the way", errTLS)
	}
	h.sum.Write(m)
	if len(h.buf) > 0 {
		return fmt.Errorf("%w: more follows the end of the handshake in its record", errTLS)
	}
	done := h.sum.Sum(nil)

	var reply []byte
	if settings {
		// Settings for HTTP/2 were agreed on; the client has none.
		m := append([]byte{typeExtensions, 0, 0, 0}, with16(append(u16s(extALPS), 0, 0))...)
		putLength(m)
		reply = append(reply, m...)
	}
	if asked {
		m := append([]byte{typeCertificate, 0, 0, 0}, with8(askContext)...)
		m = append(m, 0, 0, 0)
		putLength(m)
		reply = append(reply, m...)
	}
	h.sum.Write(reply)
	fin := append([]byte{typeFinished, 0, 0, 0}, s.finished(clientSecret, h.sum.Sum(nil))...)
	putLength(fin)
	reply = append(reply, fin...)
	var flight []byte
	if h.hello.retry == nil {
		// Old middleboxes expect this once in a connection.
		flight = record(typeCCS, version12, []byte{1})
	}
	flight = c.out.seal(flight, typeHandshake, reply)
	if _, err := c.Conn.Write(flight); err != nil {
		return err
	}
	c.in.set(s, s.derive(master, "s ap traffic", done))
	c.out.set(s, s.derive(master, "c ap traffic", done))
	return nil
}

func decompress(b []byte) ([]byte, error) {
	r := reader(b)
	alg := r.u16()
	n := r.u24()
	data := r.vec24()
	if r.bad() || alg != 2 || n > maxHandshake {
		return nil, fmt.Errorf("%w: a broken compressed certificate", errTLS)
	}
	out := make([]byte, n)
	z := brotli.NewReader(bytes.NewReader(data))
	if _, err := io.ReadFull(z, out); err != nil {
		return nil, fmt.Errorf("%w: a compressed certificate: %v", errTLS, err)
	}
	if m, _ := z.Read(make([]byte, 1)); m != 0 {
		return nil, fmt.Errorf("%w: a compressed certificate is longer than it says", errTLS)
	}
	return out, nil
}

func (s *State) certificates(b []byte) error {
	r := reader(b)
	context := r.vec8()
	list := reader(r.vec24())
	for len(list) > 0 && !list.bad() {
		s.Certificates = append(s.Certificates, list.vec24())
		list.vec16()
	}
	if r.bad() || list.bad() || len(context) > 0 || len(s.Certificates) == 0 {
		return fmt.Errorf("%w: a broken certificate message", errTLS)
	}
	return nil
}

// checkProof checks the signature that shows the server holds leaf's key.
func checkProof(leaf *x509.Certificate, b, transcript []byte) error {
	r := reader(b)
	alg := r.u16()
	sig := r.vec16()
	if r.bad() || len(r) > 0 {
		return fmt.Errorf("%w: a broken proof of the certificate", errTLS)
	}
	msg := append(bytes.Repeat([]byte{' '}, 64), "TLS 1.3, server CertificateVerify\x00"...)
	msg = append(msg, transcript...)
	digest := func(h crypto.Hash) []byte { s := h.New(); s.Write(msg); return s.Sum(nil) }
	ok := false
	switch k := leaf.PublicKey.(type) {
	case ed25519.PublicKey:
		ok = alg == 0x0807 && ed25519.Verify(k, msg, sig)
	case *ecdsa.PublicKey:
		switch {
		case alg == 0x0403 && k.Curve.Params().BitSize == 256:
			ok = ecdsa.VerifyASN1(k, digest(crypto.SHA256), sig)
		case alg == 0x0503 && k.Curve.Params().BitSize == 384:
			ok = ecdsa.VerifyASN1(k, digest(crypto.SHA384), sig)
		}
	case *rsa.PublicKey:
		if h, known := map[uint16]crypto.Hash{0x0804: crypto.SHA256, 0x0805: crypto.SHA384, 0x0806: crypto.SHA512}[alg]; known {
			ok = rsa.VerifyPSS(k, h, digest(h), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
	case *mldsa.PublicKey:
		ok = alg >= 0x0904 && alg <= 0x0906 && mldsa.Verify(k, msg, sig, nil) == nil
	}
	if !ok {
		return fmt.Errorf("%w: the server does not hold its certificate's key", errTLS)
	}
	return nil
}

func (h *handshake) judge(leaf *x509.Certificate) error {
	if h.cfg.Verify != nil {
		return h.cfg.Verify(&h.c.State, leaf)
	}
	o := x509.VerifyOptions{DNSName: h.cfg.ServerName, Roots: h.cfg.Roots, Intermediates: x509.NewCertPool()}
	if o.DNSName == "" {
		return errors.New("TLS: no server name to check the certificate for")
	}
	for _, b := range h.c.State.Certificates[1:] {
		if c, err := x509.ParseCertificate(b); err == nil {
			o.Intermediates.AddCert(c)
		}
	}
	_, err := leaf.Verify(o)
	return err
}

// reader takes a message apart. It turns nil once something is missing.
type reader []byte

func (r *reader) bad() bool { return *r == nil }

func (r *reader) take(n int) []byte {
	if *r == nil || len(*r) < n {
		*r = nil
		return nil
	}
	b := (*r)[:n:n]
	*r = (*r)[n:]
	return b
}

func (r *reader) skip(n int) { r.take(n) }

func (r *reader) number(n int) int {
	v := 0
	for _, b := range r.take(n) {
		v = v<<8 | int(b)
	}
	return v
}

func (r *reader) u16() uint16   { return uint16(r.number(2)) }
func (r *reader) u24() int      { return r.number(3) }
func (r *reader) vec8() reader  { return r.take(r.number(1)) }
func (r *reader) vec16() reader { return r.take(r.number(2)) }
func (r *reader) vec24() reader { return r.take(r.number(3)) }

func (r reader) extensions(f func(id uint16, e reader) error) error {
	seen := make(map[uint16]bool)
	for len(r) > 0 {
		if len(r) < 4 {
			return fmt.Errorf("%w: broken extensions", errTLS)
		}
		id := binary.BigEndian.Uint16(r)
		r = r[2:]
		e := r.vec16()
		if r.bad() || seen[id] {
			return fmt.Errorf("%w: broken extensions", errTLS)
		}
		seen[id] = true
		if err := f(id, e); err != nil {
			return err
		}
	}
	return nil
}
