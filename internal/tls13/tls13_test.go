package tls13

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
)

func certificate(t testing.TB, key crypto.Signer) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, DNSNames: []string{"server.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func ecdsaKey(t testing.TB) crypto.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func tcpPair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func connect(t testing.TB, sc *tls.Config, cfg Config) (*Conn, *tls.Conn, error) {
	t.Helper()
	a, b := tcpPair(t)
	s := tls.Server(b, sc)
	failed := make(chan error, 1)
	go func() {
		err := s.Handshake()
		if err != nil {
			b.Close()
		}
		failed <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := Client(ctx, a, cfg)
	if err != nil {
		a.Close()
		<-failed
		return nil, nil, err
	}
	return c, s, <-failed
}

func echoes(t *testing.T, c *Conn, s net.Conn) {
	t.Helper()
	sent := make([]byte, 3<<20+17)
	rand.Read(sent)
	var wait sync.WaitGroup
	wait.Go(func() { io.Copy(s, s); s.(interface{ CloseWrite() error }).CloseWrite() })
	wait.Go(func() {
		for b := sent; len(b) > 0; {
			n := min(len(b), 1+int(b[0])*200)
			if _, err := c.Write(b[:n]); err != nil {
				t.Error(err)
				return
			}
			b = b[n:]
		}
		c.CloseWrite()
	})
	var got bytes.Buffer
	b := make([]byte, 40000)
	for i := 0; ; i++ {
		n, err := c.Read(b[:1+i*7919%len(b)])
		got.Write(b[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	wait.Wait()
	if !bytes.Equal(got.Bytes(), sent) {
		t.Fatalf("%d bytes came back changed, of %d", got.Len(), len(sent))
	}
}

// TestAgainstGo talks to Go's own TLS.
func TestAgainstGo(t *testing.T) {
	ed := func() crypto.Signer { _, k, _ := ed25519.GenerateKey(rand.Reader); return k }()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		key    crypto.Signer
		curves []tls.CurveID
	}{
		"hybrid": {ecdsaKey(t), nil},
		"X25519": {ecdsaKey(t), []tls.CurveID{tls.X25519}},
		"P-256":  {ecdsaKey(t), []tls.CurveID{tls.CurveP256}},
		"P-384":  {rk, []tls.CurveID{tls.CurveP384}},
		"RSA":    {rk, nil},
		"ML-DSA": {ml, nil},
	} {
		t.Run(name, func(t *testing.T) {
			cert, pool := certificate(t, test.key)
			c, s, err := connect(t, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: test.curves, NextProtos: []string{"h2"}},
				Config{ServerName: "server.example", ALPN: []string{"h2", "http/1.1"}, Roots: pool})
			if err != nil {
				t.Fatal(err)
			}
			if c.State.ALPN != "h2" || s.ConnectionState().ServerName != "server.example" {
				t.Errorf("client has %q, server %+v", c.State.ALPN, s.ConnectionState())
			}
			echoes(t, c, s)
		})
	}
	// Browsers do not take Ed25519 certificates, and Go's server keeps to
	// what the client offers.
	cert, pool := certificate(t, ed)
	if _, _, err := connect(t, &tls.Config{Certificates: []tls.Certificate{cert}}, Config{ServerName: "server.example", Roots: pool}); err == nil {
		t.Error("an Ed25519 certificate was offered")
	}
}

func TestRefusals(t *testing.T) {
	cert, pool := certificate(t, ecdsaKey(t))
	_, other := certificate(t, ecdsaKey(t))
	sc := &tls.Config{Certificates: []tls.Certificate{cert}}
	for name, cfg := range map[string]Config{
		"another name":      {ServerName: "other.example", Roots: pool},
		"another authority": {ServerName: "server.example", Roots: other},
		"no name":           {Roots: pool},
	} {
		if _, _, err := connect(t, sc, cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := connect(t, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12},
		Config{ServerName: "server.example", Roots: pool}); err == nil || !strings.Contains(err.Error(), "TLS 1.3") {
		t.Errorf("TLS 1.2: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	a, _ := tcpPair(t)
	if _, err := Client(ctx, a, Config{ServerName: "x"}); err != context.DeadlineExceeded {
		t.Errorf("a silent server: %v", err)
	}
}

// TestTampering changes one byte of what the server sends.
func TestTampering(t *testing.T) {
	cert, pool := certificate(t, ecdsaKey(t))
	for _, at := range []int{3, 11, 60, 90, 200, 1300, 1400, 1700, 1900} {
		a, b := tcpPair(t)
		s := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{cert}})
		go func() { s.Handshake(); b.Close() }()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		if c, err := Client(ctx, &flipper{Conn: a, at: at}, Config{ServerName: "server.example", Roots: pool}); err == nil {
			if n, err := c.Read(make([]byte, 1)); err == nil {
				t.Errorf("byte %d: read %d", at, n)
			}
		}
		cancel()
	}
}

type flipper struct {
	net.Conn
	at int
}

func (f *flipper) Read(b []byte) (int, error) {
	n, err := f.Conn.Read(b)
	if f.at >= 0 && f.at < n {
		b[f.at] ^= 1
	}
	f.at -= n
	return n, err
}

// TestOpenSSL talks to OpenSSL, which updates its keys on request.
func TestOpenSSL(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl here")
	}
	if about, _ := exec.Command(bin, "version", "-p").Output(); runtime.GOOS == "windows" && !bytes.Contains(about, []byte("Cygwin")) {
		// Only Git's, a Cygwin program, reads its commands from a pipe.
		// The others look at the console alone.
		t.Skipf("%s takes no commands from a test: %s", bin, about)
	}
	key := ecdsaKey(t)
	cert, pool := certificate(t, key)
	dir := t.TempDir()
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	file := filepath.Join(dir, "server.pem")
	os.WriteFile(file, append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})...), 0o600)
	for _, suite := range []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"} {
		l, _ := net.Listen("tcp4", "127.0.0.1:0")
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		cmd := exec.Command(bin, "s_server", "-accept", "127.0.0.1:"+strconv.Itoa(port), "-key", file, "-cert", file, "-tls1_3", "-ciphersuites", suite, "-naccept", "1", "-verify", "1")
		in, _ := cmd.StdinPipe()
		var out lockedBuffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var a net.Conn
		for range 100 {
			if a, err = net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		c, err := Client(ctx, a, Config{ServerName: "server.example", Roots: pool})
		cancel()
		if err != nil {
			t.Fatalf("%s: %v\n%s", suite, err, out.String())
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		// K changes both ends' keys, k only the server's.
		for _, cmd := range []string{"K\n", "k\n", "K\n"} {
			c.Write([]byte("to the server\n"))
			io.WriteString(in, cmd)
			time.Sleep(50 * time.Millisecond)
			io.WriteString(in, "to the client\n")
			b := make([]byte, 14)
			if _, err := io.ReadFull(c, b); err != nil || string(b) != "to the client\n" {
				t.Fatalf("%s after %q: %q, %v\n%s", suite, cmd, b, err, out.String())
			}
		}
		c.Write([]byte("the end\n"))
		for range 100 {
			if strings.Contains(out.String(), "the end") {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if n := strings.Count(out.String(), "to the server"); n != 3 || !strings.Contains(out.String(), "the end") {
			t.Errorf("%s: the server saw %d of 3 lines:\n%s", suite, n, out.String())
		}
		c.Conn.Close()
		in.Close()
		cmd.Process.Kill()
		cmd.Wait()
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(b)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// TestFree ends the encryption in each direction in the middle.
func TestFree(t *testing.T) {
	cert, pool := certificate(t, ecdsaKey(t))
	c, s, err := connect(t, &tls.Config{Certificates: []tls.Certificate{cert}}, Config{ServerName: "server.example", Roots: pool})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		io.WriteString(s, "sealed")
		io.WriteString(s.NetConn(), "open")
		s.NetConn().(*net.TCPConn).CloseWrite()
	}()
	b := make([]byte, 3)
	io.ReadFull(c, b)
	time.Sleep(20 * time.Millisecond)
	c.ReadFree()
	rest, err := io.ReadAll(c)
	if err != nil || string(b)+string(rest) != "sealedopen" {
		t.Errorf("got %q and %q, %v", b, rest, err)
	}
	c.Write([]byte("sealed"))
	b = make([]byte, 6)
	io.ReadFull(s, b)
	c.WriteFree()
	c.Write([]byte("open"))
	c.CloseWrite()
	rest, err = io.ReadAll(s.NetConn())
	if string(b)+string(rest) != "sealedopen" {
		t.Errorf("the server got %q and %q, %v", b, rest, err)
	}
}

func TestDecompress(t *testing.T) {
	want := bytes.Repeat([]byte("certificate "), 300)
	var z bytes.Buffer
	w := brotli.NewWriter(&z)
	w.Write(want)
	w.Close()
	build := func(n int, data []byte) []byte {
		b := []byte{0, 2, byte(n >> 16), byte(n >> 8), byte(n), byte(len(data) >> 16), byte(len(data) >> 8), byte(len(data))}
		return append(b, data...)
	}
	if got, err := decompress(build(len(want), z.Bytes())); err != nil || !bytes.Equal(got, want) {
		t.Error(err)
	}
	for _, n := range []int{len(want) - 1, len(want) + 1, 1 << 23} {
		if _, err := decompress(build(n, z.Bytes())); err == nil {
			t.Errorf("a length of %d was accepted", n)
		}
	}
}

// TestHello checks the layout by its numbers: what a browser's has, in any
// order.
func TestHello(t *testing.T) {
	orders := make(map[string]bool)
	for range 20 {
		h, err := newHello("server.example", []string{"h2", "http/1.1"})
		if err != nil {
			t.Fatal(err)
		}
		m := h.marshal()
		if len(m) != 4+int(m[1])<<16+int(m[2])<<8+int(m[3]) || !bytes.Equal(m[SessionIDOffset:SessionIDOffset+32], h.sessionID[:]) {
			t.Fatal("the hello is not laid out as it says")
		}
		r := reader(m[4+2+32:])
		r.vec8()
		if n := len(r.vec16()); n != 32 {
			t.Errorf("%d bytes of ciphers", n)
		}
		r.vec8()
		exts := r.vec16()
		if r.bad() || len(r) > 0 {
			t.Fatal("trailing bytes")
		}
		var ids []uint16
		if err := exts.extensions(func(id uint16, _ reader) error { ids = append(ids, id); return nil }); err != nil {
			t.Fatal(err)
		}
		isGrease := func(id uint16) bool { return id&0x0f0f == 0x0a0a && id>>8 == id&0xff }
		if len(ids) != 19 || !isGrease(ids[0]) || !isGrease(ids[len(ids)-1]) {
			t.Errorf("extensions %v", ids)
		}
		orders[string(u16s(ids[1:len(ids)-1]...))] = true
	}
	if len(orders) < 2 {
		t.Error("the order never changes")
	}
}

func FuzzServer(f *testing.F) {
	f.Add([]byte{22, 3, 3, 0, 4, 2, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, z := net.Pipe()
		go func() { io.Copy(io.Discard, z) }()
		go func() { z.Write(b); z.Close() }()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := Client(ctx, a, Config{ServerName: "x"}); err == nil {
			t.Error("a handshake with noise")
		}
	})
}

func BenchmarkConn(b *testing.B) {
	cert, pool := certificate(b, ecdsaKey(b))
	for _, way := range []string{"up", "down"} {
		b.Run(way, func(b *testing.B) {
			c, s, err := connect(b, &tls.Config{Certificates: []tls.Certificate{cert}}, Config{ServerName: "server.example", Roots: pool})
			if err != nil {
				b.Fatal(err)
			}
			const chunk = 128 << 10
			b.SetBytes(chunk)
			var w io.Writer = c
			var r io.Reader = s
			if way == "down" {
				w, r = s, c
			}
			go func() {
				buf := make([]byte, chunk)
				for {
					if _, err := w.Write(buf); err != nil {
						return
					}
				}
			}()
			buf := make([]byte, chunk)
			for b.Loop() {
				if _, err := io.ReadFull(r, buf); err != nil {
					b.Fatal(err)
				}
			}
			c.Conn.Close()
			s.NetConn().Close()
		})
	}
}

// Empty records, which REALITY servers send in the place of tickets, leave
// the records behind them alone.
func TestEmptyRecords(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	s := suiteOf(aes128GCM)
	secret := make([]byte, s.hash().Size())
	var out half
	out.set(s, secret)
	c := &Conn{Conn: near}
	c.in.set(s, secret)

	long := bytes.Repeat([]byte("0123456789abcdef"), 500)
	first := out.seal(nil, typeApplication, make([]byte, 300))
	first = append(first, out.seal(nil, 0, append([]byte{typeApplication}, make([]byte, 50)...))...)
	second := out.seal(nil, typeApplication, []byte("abc"))
	second = append(second, out.seal(nil, typeApplication, long)...)
	go func() {
		far.Write(first)
		far.Write(second)
		far.Close()
	}()
	if _, err := io.ReadFull(c, make([]byte, 300)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "ab" {
		t.Fatalf("%q, %v", b, err)
	}
	if got, err := io.ReadAll(c); string(got) != "c"+string(long) {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
}
