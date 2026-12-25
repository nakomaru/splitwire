package vless

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"sync"

	"splitwire/internal/tls13"
)

// vision is the state of the Vision flow.
//
// Each direction starts as blocks: a command, the lengths of content and
// padding, and the two. The padding hides the lengths of the messages of a
// TLS handshake that passes inside. Once the handshake is over, the last
// block's command either ends the padding or, when the TLS inside is 1.3,
// also the encryption around it: what follows is encrypted by the app and
// indistinguishable from the tunnel's own records.
type vision struct {
	id ID

	mu    sync.Mutex
	seen  int // messages looked at, both ways
	isTLS bool
	// answered is set once the inner server's hello was found, and direct
	// when it settles on TLS 1.3 with a usual cipher.
	answered, direct bool
	hello            []byte // the start of what the inner server sends

	// Writing.
	padding bool
	started bool
	walk    recordWalk
	wbuf    []byte

	// Reading.
	reading readState
	left    int // of the content or padding under way
	pad     int
	command byte
	peek    []byte
}

type readState int

const (
	readStart readState = iota
	readHeader
	readContent
	readPadding
	readPlain
)

const (
	blockContinue byte = 0
	blockEnd      byte = 1
	blockDirect   byte = 2

	// lookAt is how many messages the search for TLS covers.
	lookAt = 8
	// maxBlock is the longest block that Xray makes, with its header and
	// the ID that starts the first.
	maxBlock  = 8192
	blockHead = 5
)

func newVision(id ID) *vision { return &vision{id: id, padding: true} }

func below(n int) int {
	v, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
	return int(v.Int64())
}

// block appends a block. A long padding brings short content to the length
// of a certificate message.
func (v *vision) block(b []byte, command byte, content []byte, long bool) []byte {
	if !v.started {
		b = append(b, v.id[:]...)
		v.started = true
	}
	pad := below(256)
	if long && len(content) < 900 {
		pad = 900 + below(500) - len(content)
	}
	pad = min(pad, maxBlock-16-blockHead-len(content))
	b = append(b, command)
	b = binary.BigEndian.AppendUint16(b, uint16(len(content)))
	b = binary.BigEndian.AppendUint16(b, uint16(pad))
	b = append(b, content...)
	return append(b, make([]byte, pad)...)
}

// write sends b, after head when that is not nil.
func (v *vision) write(c *tls13.Conn, head, b []byte) error {
	if !v.padding {
		_, err := c.Write(b)
		return err
	}
	out := append(v.wbuf[:0], head...)
	if len(b) == 0 {
		_, err := c.Write(v.block(out, blockContinue, nil, true))
		return err
	}
	v.mu.Lock()
	if v.seen < lookAt {
		v.seen++
		if len(b) >= 6 && b[0] == 0x16 && b[1] == 3 && b[5] == 1 {
			v.isTLS = true
		}
	}
	isTLS, answered, direct, seen := v.isTLS, v.answered, v.direct, v.seen
	v.mu.Unlock()

	// The switch has to fall between two records of the inner TLS.
	end := v.walk.next(b)
	last := blockContinue
	switch {
	case isTLS && end > 0:
		last = blockEnd
		if direct {
			last = blockDirect
		}
	case !answered && seen >= lookAt-1:
		last, end = blockEnd, len(b)
	default:
		end = len(b)
	}
	rest := b[end:]
	b = b[:end]
	const most = maxBlock - 16 - blockHead - 256
	for len(b) > most {
		out = v.block(out, blockContinue, b[:most], false)
		b = b[most:]
	}
	out = v.block(out, last, b, isTLS)
	v.wbuf = out
	if _, err := c.Write(out); err != nil {
		return err
	}
	if last == blockContinue {
		return nil
	}
	v.padding, v.wbuf = false, nil
	if last == blockDirect {
		c.WriteFree()
	}
	if len(rest) > 0 {
		_, err := c.Write(rest)
		return err
	}
	return nil
}

// recordWalk follows the TLS records of a stream.
type recordWalk struct {
	left int // of the record under way
	typ  byte
	lost bool // the stream is no TLS, or a header was cut in two
}

// next takes the following bytes and returns where the last record of
// application data ends in them, or 0 when there is none or a handshake
// is under way.
func (w *recordWalk) next(b []byte) int {
	if w.lost {
		w.left, w.typ, w.lost = 0, 0, false
	}
	end, at := 0, w.left
	handshake := at > 0 && w.typ == 0x16
	if at > 0 && w.typ == 0x17 && at <= len(b) {
		end = at
	}
	for at+5 <= len(b) {
		w.typ = b[at]
		if w.typ < 0x14 || w.typ > 0x17 || b[at+1] != 3 {
			w.lost = true
			return 0
		}
		handshake = handshake || w.typ == 0x16
		at += 5 + int(binary.BigEndian.Uint16(b[at+3:]))
		if w.typ == 0x17 && at <= len(b) {
			end = at
		}
	}
	w.left = at - len(b)
	if at < len(b) {
		w.lost = true
	}
	if handshake {
		return 0
	}
	return end
}

// look searches what the inner server sends for its hello.
func (v *vision) look(b []byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.answered || v.seen >= lookAt {
		return
	}
	v.hello = append(v.hello, b...)
	h := v.hello
	if len(h) < 6 {
		return
	}
	v.seen++
	if h[0] != 0x16 || h[1] != 3 || h[5] != 2 {
		v.hello = nil
		return
	}
	v.isTLS = true
	n := 5 + int(binary.BigEndian.Uint16(h[3:]))
	if len(h) < n {
		return
	}
	v.answered, v.hello = true, nil
	h = h[:n]
	// The message, its version, a random value and the session ID come
	// before the cipher.
	at := 5 + 4 + 2 + 32
	if len(h) <= at || len(h) < at+1+int(h[at])+2 {
		return
	}
	cipher := binary.BigEndian.Uint16(h[at+1+int(h[at]):])
	v.direct = cipher >= 0x1301 && cipher <= 0x1304 && bytes.Contains(h, []byte{0, 0x2b, 0, 2, 3, 4})
}

// read reads content into b.
func (v *vision) read(c *tls13.Conn, b []byte) (int, error) {
	for {
		if v.reading == readPlain {
			if len(v.peek) > 0 {
				n := copy(b, v.peek)
				v.peek = v.peek[n:]
				return n, nil
			}
			return c.Read(b)
		}
		if len(v.peek) == 0 {
			buf := make([]byte, maxBlock)
			n, err := c.Read(buf)
			if n == 0 {
				return 0, err
			}
			v.peek = buf[:n]
		}
		switch v.reading {
		case readStart:
			// A server that does not pad leaves the ID out.
			if n := min(16, len(v.peek)); !bytes.Equal(v.peek[:n], v.id[:n]) {
				v.reading = readPlain
				continue
			}
			ok, err := v.want(c, 16)
			if !ok {
				return 0, err
			}
			if !bytes.Equal(v.peek[:16], v.id[:]) {
				v.reading = readPlain
				continue
			}
			v.peek = v.peek[16:]
			v.reading = readHeader
		case readHeader:
			ok, err := v.want(c, blockHead)
			if !ok {
				return 0, err
			}
			h := v.peek
			v.command, v.left, v.pad = h[0], int(binary.BigEndian.Uint16(h[1:])), int(binary.BigEndian.Uint16(h[3:]))
			v.peek = h[blockHead:]
			v.reading = readContent
			if v.left == 0 {
				v.content(c)
			}
		case readContent:
			n := copy(b, v.peek[:min(len(v.peek), v.left)])
			v.peek = v.peek[n:]
			v.left -= n
			if v.left == 0 {
				v.content(c)
			}
			v.look(b[:n])
			return n, nil
		case readPadding:
			n := min(len(v.peek), v.left)
			v.peek = v.peek[n:]
			v.left -= n
			if v.left == 0 {
				v.finish(c)
			}
		}
	}
}

// content moves on from a block's content to its padding.
func (v *vision) content(c *tls13.Conn) {
	v.reading, v.left = readPadding, v.pad
	if v.left == 0 {
		v.finish(c)
	}
}

// finish moves on from a block.
func (v *vision) finish(c *tls13.Conn) {
	switch v.command {
	case blockContinue:
		v.reading = readHeader
		return
	case blockDirect:
		c.ReadFree()
	}
	v.reading = readPlain
}

// want makes n bytes available in v.peek.
func (v *vision) want(c *tls13.Conn, n int) (bool, error) {
	for len(v.peek) < n {
		buf := make([]byte, maxBlock)
		m, err := c.Read(buf)
		if m == 0 {
			return false, err
		}
		v.peek = append(v.peek[:len(v.peek):len(v.peek)], buf[:m]...)
	}
	return true, nil
}
