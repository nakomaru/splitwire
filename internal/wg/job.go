package wg

import (
	"encoding/binary"
	"net/netip"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	"splitwire/internal/udpio"
)

const (
	// maxParts is the most messages of a job, as many as one run carries.
	maxParts = 64
	// inlineParts is how many messages are handled without the workers.
	inlineParts = 4
)

// part is one transport message of a job.
type part struct {
	b       []byte // the message from its header on
	keys    *keypair
	counter uint64
	plain   []byte // what it held; nil when it was not genuine
}

// job is a run of transport messages in one buffer, sealed or opened
// together by one worker.
type job struct {
	buf     [udpio.BufferSize]byte
	n       int
	size    int // of each message on the wire, but the last
	parts   []part
	sealing bool
	src     netip.AddrPort
	dst     netip.AddrPort
	ready   chan struct{}
}

var jobPool = sync.Pool{New: func() any {
	return &job{parts: make([]part, 0, maxParts), ready: make(chan struct{}, 1)}
}}

func getJob() *job { return jobPool.Get().(*job) }

func putJob(j *job) {
	clear(j.parts)
	j.parts, j.n, j.size = j.parts[:0], 0, 0
	jobPool.Put(j)
}

func (j *job) seal() {
	var nonce [chacha20poly1305.NonceSize]byte
	for i := range j.parts {
		m := &j.parts[i]
		binary.LittleEndian.PutUint64(nonce[4:], m.counter)
		body := m.b[transportHeader : len(m.b)-tagSize]
		m.keys.send.Seal(body[:0], nonce[:], body, nil)
	}
}

func (j *job) open() {
	var nonce [chacha20poly1305.NonceSize]byte
	for i := range j.parts {
		m := &j.parts[i]
		m.counter = binary.LittleEndian.Uint64(m.b[8:])
		if m.counter >= rejectAfterMessages {
			continue
		}
		binary.LittleEndian.PutUint64(nonce[4:], m.counter)
		body := m.b[transportHeader:]
		if plain, err := m.keys.receive.Open(body[:0], nonce[:], body, nil); err == nil {
			m.plain = plain
			if m.plain == nil {
				m.plain = body[:0]
			}
		}
	}
}
