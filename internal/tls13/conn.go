// Package tls13 is a TLS 1.3 client whose first message looks like that of
// a browser. It can also stop encrypting partway, which a tunnel that
// carries traffic encrypted already makes use of.
package tls13

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

var errTLS = errors.New("TLS")

const (
	recordHeader = 5
	tagLen       = 16
	maxContent   = 16384
	// maxRecord is the longest encrypted record, with its header.
	maxRecord = recordHeader + maxContent + 256

	typeCCS         byte = 20
	typeAlert       byte = 21
	typeHandshake   byte = 22
	typeApplication byte = 23

	typeClientHello        byte = 1
	typeServerHello        byte = 2
	typeNewSessionTicket   byte = 4
	typeExtensions         byte = 8
	typeCertificate        byte = 11
	typeCertificateRequest byte = 13
	typeCertificateVerify  byte = 15
	typeFinished           byte = 20
	typeKeyUpdate          byte = 24
	typeCompressedCert     byte = 25
	typeMessageHash        byte = 254

	// readSize is how much a read asks the network for: several records,
	// so that a call to the system costs each of them little.
	readSize  = 8 * maxRecord
	writeSize = 4 * (recordHeader + maxContent + 1 + tagLen)
)

// State is what the handshake found.
type State struct {
	// ALPN is the protocol the server picked, or "".
	ALPN string
	// Certificates are the server's, in DER, its own first.
	Certificates [][]byte
	// ClientHello and ServerHello are the messages, with their headers.
	ClientHello, ServerHello []byte
	Suite, Group             uint16
}

// Conn is a client's TLS connection.
type Conn struct {
	net.Conn
	State State

	rmu   sync.Mutex
	in    half
	raw   []byte // the buffer raw records arrive in
	at    int    // raw[at:end] is unread
	end   int
	plain []byte // decrypted and unread; lies in raw
	hand  []byte // an incomplete handshake message
	rerr  error
	rfree bool // Read passes the network's bytes on as they are

	wmu   sync.Mutex
	out   half
	wbuf  []byte
	werr  error
	wfree bool
	ended bool
}

// fill reads until n raw bytes are there.
func (c *Conn) fill(n int) error {
	if c.end-c.at >= n {
		return nil
	}
	if c.raw == nil {
		c.raw = make([]byte, readSize)
	}
	if c.at > 0 && (c.at == c.end || c.at+n > len(c.raw)) {
		c.end = copy(c.raw, c.raw[c.at:c.end])
		c.at = 0
	}
	for c.end-c.at < n {
		m, err := c.Conn.Read(c.raw[c.end:])
		c.end += m
		if err != nil && c.end-c.at < n {
			if err == io.EOF && c.end > c.at {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// record returns the next raw record, valid until the next call.
func (c *Conn) record() ([]byte, error) {
	if err := c.fill(recordHeader); err != nil {
		return nil, err
	}
	n := recordHeader + int(binary.BigEndian.Uint16(c.raw[c.at+3:]))
	if n > maxRecord || c.raw[c.at] < typeCCS || c.raw[c.at] > typeApplication || c.raw[c.at+1] != 3 {
		return nil, fmt.Errorf("%w: the server does not speak it", errTLS)
	}
	if err := c.fill(n); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	r := c.raw[c.at : c.at+n : c.at+n]
	c.at += n
	return r, nil
}

// next returns the content of the next record that is not empty and matters.
// It decrypts into dst when the content fits there, and in place otherwise.
func (c *Conn) next(dst []byte) ([]byte, byte, error) {
	for empty := 0; empty < 32; empty++ {
		r, err := c.record()
		if err != nil {
			return nil, 0, err
		}
		data, typ := r[recordHeader:], r[0]
		if typ == typeCCS {
			continue // means nothing in TLS 1.3
		}
		if c.in.aead != nil {
			if typ != typeApplication || len(data) < tagLen+1 {
				return nil, 0, fmt.Errorf("%w: an unencrypted record", errTLS)
			}
			to := dst
			if len(to) < len(data)-tagLen {
				to = data
			}
			if data, typ, err = c.in.open(to, r); err != nil {
				return nil, 0, err
			}
		}
		if typ == typeAlert {
			return nil, 0, alertError(data)
		}
		if len(data) > 0 {
			return data, typ, nil
		}
	}
	return nil, 0, fmt.Errorf("%w: only empty records", errTLS)
}

func alertError(b []byte) error {
	if len(b) != 2 {
		return fmt.Errorf("%w: a broken alert", errTLS)
	}
	if b[1] == 0 || b[1] == 90 {
		return io.EOF
	}
	return fmt.Errorf("%w: the server says %s", errTLS, alertName(b[1]))
}

func alertName(code byte) string {
	switch code {
	case 40:
		return "handshake failure"
	case 42, 43, 44, 45, 46:
		return "the certificate is not accepted"
	case 47:
		return "illegal parameter"
	case 50:
		return "a message cannot be decoded"
	case 51:
		return "a check failed"
	case 70:
		return "the protocol version is not supported"
	case 80:
		return "internal error"
	case 112:
		return "unknown server name"
	case 120:
		return "no common application protocol"
	}
	return fmt.Sprintf("alert %d", code)
}

// Read implements net.Conn.
func (c *Conn) Read(b []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(b) == 0 {
		return 0, nil
	}
	for {
		if len(c.plain) > 0 {
			n := copy(b, c.plain)
			c.plain = c.plain[n:]
			return n, nil
		}
		if c.rerr != nil {
			return 0, c.rerr
		}
		if c.rfree {
			if c.at < c.end {
				n := copy(b, c.raw[c.at:c.end])
				c.at += n
				return n, nil
			}
			c.raw = nil
			return c.Conn.Read(b)
		}
		data, typ, err := c.next(b)
		if err != nil {
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				c.rerr = err
			}
			return 0, err
		}
		switch typ {
		case typeApplication:
			if &data[0] == &b[0] {
				return len(data), nil
			}
			c.plain = data
		case typeHandshake:
			if err := c.afterwards(data); err != nil {
				c.rerr = err
			}
		default:
			c.rerr = fmt.Errorf("%w: a record of type %d", errTLS, typ)
		}
	}
}

// Buffered reports how many bytes Read returns without the network.
func (c *Conn) Buffered() int {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.rfree {
		return len(c.plain) + c.end - c.at
	}
	return len(c.plain)
}

// ReadFree ends decryption: once the bytes that are decrypted already have
// been read, Read returns what arrives as it is.
func (c *Conn) ReadFree() {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	c.rfree = true
}

// WriteFree ends encryption: from now on Write sends bytes as they are.
func (c *Conn) WriteFree() {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.wfree, c.wbuf = true, nil
}

// afterwards handles handshake messages that follow the handshake.
func (c *Conn) afterwards(data []byte) error {
	c.hand = append(c.hand, data...)
	for len(c.hand) >= 4 {
		n := 4 + int(c.hand[1])<<16 + int(c.hand[2])<<8 + int(c.hand[3])
		if n > maxHandshake {
			return fmt.Errorf("%w: a handshake message of %d bytes", errTLS, n)
		}
		if len(c.hand) < n {
			return nil
		}
		m := c.hand[:n]
		switch m[0] {
		case typeNewSessionTicket:
			// Every connection is a new one: resuming links them together
			// for whoever watches.
		case typeKeyUpdate:
			if n != 5 || m[4] > 1 || len(c.hand) != n {
				return fmt.Errorf("%w: a broken key update", errTLS)
			}
			c.in.update()
			if m[4] == 1 {
				if err := c.updateKey(); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("%w: handshake message %d after the handshake", errTLS, m[0])
		}
		c.hand = c.hand[n:]
	}
	if len(c.hand) == 0 {
		c.hand = nil
	}
	return nil
}

func (c *Conn) updateKey() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wfree || c.ended {
		return nil
	}
	_, err := c.Conn.Write(c.out.seal(nil, typeHandshake, []byte{typeKeyUpdate, 0, 0, 1, 0}))
	c.out.update()
	return err
}

// Write implements net.Conn.
func (c *Conn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.werr != nil {
		return 0, c.werr
	}
	if c.ended {
		return 0, net.ErrClosed
	}
	if c.wfree {
		return c.Conn.Write(b)
	}
	done := 0
	for done < len(b) {
		c.wbuf = c.wbuf[:0]
		sent := done
		for sent < len(b) && len(c.wbuf)+recordHeader+maxContent+1+tagLen <= writeSize {
			n := min(len(b)-sent, maxContent)
			c.wbuf = c.out.seal(c.wbuf, typeApplication, b[sent:sent+n])
			sent += n
		}
		if _, err := c.Conn.Write(c.wbuf); err != nil {
			// A record may be out in part, so nothing can follow it.
			c.werr = err
			return done, err
		}
		done = sent
	}
	if cap(c.wbuf) < writeSize && len(b) > maxContent {
		c.wbuf = make([]byte, 0, writeSize)
	}
	return done, nil
}

// CloseWrite tells the server that nothing more comes.
func (c *Conn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.ended {
		return nil
	}
	c.ended = true
	if !c.wfree && c.werr == nil && c.out.aead != nil {
		c.Conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Conn.Write(c.out.seal(nil, typeAlert, []byte{1, 0})); err != nil {
			return err
		}
	}
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
