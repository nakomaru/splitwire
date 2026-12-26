// Package reality is the client side of REALITY: a TLS connection that
// looks like one to someone else's website, with a server that proves who it
// is by a key the client knows.
//
// The client hides a token in the session ID of its first message, which
// only the server can read. The server answers a client with a valid token
// itself, and passes everyone else on to the website.
package reality

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"splitwire/internal/tls13"
)

// version is the release of Xray whose protocol this is. Servers can refuse
// clients below a version.
var version = [3]byte{26, 12, 22}

// Config describes a REALITY server.
type Config struct {
	// ServerName is the website whose name the connection shows.
	ServerName string
	// PublicKey is the server's X25519 key.
	PublicKey [32]byte
	// ShortID is one of the up to 8 byte IDs the server accepts.
	ShortID []byte
	// SignatureKey is the server's ML-DSA-65 key, which protects the proof
	// of its identity from quantum computers. Empty when it has none.
	SignatureKey []byte
}

// ErrNotServer reports that the website itself answered, or someone who
// stands in for it: the key or ID is wrong, the clocks differ too much, or
// the connection is diverted.
var ErrNotServer = errors.New("REALITY: the server does not know this key, or something is between it and this computer")

// Client performs the handshake over nc.
func Client(ctx context.Context, nc net.Conn, cfg *Config) (*tls13.Conn, error) {
	peer, err := ecdh.X25519().NewPublicKey(cfg.PublicKey[:])
	if err != nil {
		return nil, err
	}
	if len(cfg.ShortID) > 8 {
		return nil, fmt.Errorf("REALITY: a short ID of %d bytes", len(cfg.ShortID))
	}
	var auth []byte
	return tls13.Client(ctx, nc, tls13.Config{
		ServerName: cfg.ServerName,
		ALPN:       []string{"h2", "http/1.1"},
		Prepare: func(hello []byte, key *ecdh.PrivateKey) (err error) {
			auth, err = seal(hello, key, peer, cfg.ShortID)
			return err
		},
		Verify: func(s *tls13.State, leaf *x509.Certificate) error { return verify(s, leaf, auth, cfg.SignatureKey) },
	})
}

// seal puts the token into the hello and returns the key both ends share.
func seal(hello []byte, key *ecdh.PrivateKey, peer *ecdh.PublicKey, shortID []byte) ([]byte, error) {
	random := hello[6:38]
	id := hello[tls13.SessionIDOffset : tls13.SessionIDOffset+32]
	shared, err := key.ECDH(peer)
	if err != nil {
		return nil, err
	}
	auth, err := hkdf.Key(sha256.New, shared, random[:20], "REALITY", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(auth)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	var token [16]byte
	copy(token[:], version[:])
	binary.BigEndian.PutUint32(token[4:], uint32(time.Now().Unix()))
	copy(token[8:], shortID)
	clear(id)
	copy(id, gcm.Seal(nil, random[20:], token[:], hello))
	return auth, nil
}

// verify checks that the certificate is one the server made with the shared
// key, and not the website's.
func verify(s *tls13.State, leaf *x509.Certificate, auth, signatureKey []byte) error {
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return ErrNotServer
	}
	m := hmac.New(sha512.New, auth)
	m.Write(pub)
	if !hmac.Equal(m.Sum(nil), leaf.Signature) {
		return ErrNotServer
	}
	if len(signatureKey) == 0 {
		return nil
	}
	k, err := mldsa.NewPublicKey(mldsa.MLDSA65(), signatureKey)
	if err != nil {
		return err
	}
	if len(leaf.Extensions) == 0 {
		return errors.New("REALITY: the server has no ML-DSA key")
	}
	m.Write(s.ClientHello)
	m.Write(s.ServerHello)
	if mldsa.Verify(k, m.Sum(nil), leaf.Extensions[0].Value, nil) != nil {
		return errors.New("REALITY: the server's ML-DSA key is another one")
	}
	return nil
}
