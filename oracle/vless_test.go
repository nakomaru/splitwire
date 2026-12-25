// Package oracle tests SplitWire's protocols against other implementations.
package oracle

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	_ "github.com/xtls/xray-core/transport/internet/raw"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/tls"

	"splitwire/internal/reality"
	"splitwire/internal/tls13"
	"splitwire/internal/tunnel"
	"splitwire/internal/vless"
)

const user = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"

// certificate makes one with an extension of the given size.
func certificate(t testing.TB, padding int) (tls.Certificate, *x509.CertPool, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, DNSNames: []string{"example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	if padding > 0 {
		tpl.ExtraExtensions = []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 99999, 1}, Value: make([]byte, padding)}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	k, _ := x509.MarshalPKCS8PrivateKey(key)
	lines := func(b *pem.Block) string {
		return `"` + strings.Join(strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(b))), "\n"), `","`) + `"`
	}
	conf := fmt.Sprintf(`{"certificate":[%s],"key":[%s]}`, lines(&pem.Block{Type: "CERTIFICATE", Bytes: der}), lines(&pem.Block{Type: "PRIVATE KEY", Bytes: k}))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool, conf
}

func freePort(t testing.TB) int {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// server starts Xray and returns the configuration of a client for it.
func server(t testing.TB, flow, security string, signed bool) vless.Config {
	t.Helper()
	cfg := vless.Config{Flow: flow}
	cfg.ID, _ = vless.ParseID(user)
	port := freePort(t)
	cfg.Server = fmt.Sprintf("127.0.0.1:%d", port)
	var settings string
	switch security {
	case "reality":
		cover := httptest.NewUnstartedServer(http.NotFoundHandler())
		cover.EnableHTTP2 = true
		if signed {
			// The signature needs the room of a long certificate.
			big, _, _ := certificate(t, 5000)
			cover.TLS = &tls.Config{Certificates: []tls.Certificate{big}}
		}
		cover.StartTLS()
		t.Cleanup(cover.Close)
		key, _ := ecdh.X25519().GenerateKey(rand.Reader)
		b64 := base64.RawURLEncoding.EncodeToString
		cfg.Reality = &reality.Config{ServerName: "example.com", PublicKey: [32]byte(key.PublicKey().Bytes()), ShortID: []byte{1, 2, 3, 4}}
		extra := ""
		if signed {
			seed := make([]byte, 32)
			rand.Read(seed)
			k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Reality.SignatureKey = k.PublicKey().Bytes()
			extra = fmt.Sprintf(`,"mldsa65Seed":%q`, b64(seed))
		}
		settings = fmt.Sprintf(`"realitySettings":{"target":%q,"serverNames":["example.com"],"privateKey":%q,"shortIds":["01020304"]%s}`,
			cover.Listener.Addr(), b64(key.Bytes()), extra)
	case "tls":
		_, pool, conf := certificate(t, 0)
		cfg.TLS = tls13.Config{ServerName: "example.com", ALPN: []string{"h2", "http/1.1"}, Roots: pool}
		settings = `"tlsSettings":{"certificates":[` + conf + `]}`
	}
	conf := fmt.Sprintf(`{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
		"settings":{"clients":[{"id":%q,"flow":%q}],"decryption":"none"},
		"streamSettings":{"network":"raw","security":%q,%s}}],
		"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.0/8"]}]}}]}`, port, user, flow, security, settings)
	s, err := core.StartInstance("json", []byte(conf))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return cfg
}

func listen(t testing.TB, f func(net.Conn)) tunnel.Target {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); f(c) }()
		}
	}()
	return tunnel.Target{Addr: l.Addr().(*net.TCPAddr).AddrPort()}
}

func dial(t testing.TB, c *vless.Client, to tunnel.Target) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	n, err := c.DialTCP(ctx, to)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	n.SetDeadline(time.Now().Add(20 * time.Second))
	return n
}

// echoes sends data in uneven pieces, ends that direction, and expects all
// of it back.
func echoes(t *testing.T, c net.Conn, size int) {
	t.Helper()
	sent := make([]byte, size)
	rand.Read(sent)
	go func() {
		for i, b := 0, sent; len(b) > 0; i++ {
			n := min(len(b), 1+i*3571%50000)
			if _, err := c.Write(b[:n]); err != nil {
				t.Error(err)
				return
			}
			b = b[n:]
		}
		c.(interface{ CloseWrite() error }).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, sent) {
		t.Errorf("%d bytes came back of %d, %v", len(got), size, err)
	}
}

func TestVLESS(t *testing.T) {
	for _, test := range []struct {
		flow, security string
		signed         bool
	}{{vless.Vision, "reality", false}, {vless.Vision, "reality", true}, {"", "reality", false}, {vless.Vision, "tls", false}, {"", "tls", false}} {
		t.Run(fmt.Sprintf("%s %s signed=%v", test.security, test.flow, test.signed), func(t *testing.T) {
			t.Parallel()
			c, err := vless.New(server(t, test.flow, test.security, test.signed))
			if err != nil {
				t.Fatal(err)
			}
			echo := listen(t, func(c net.Conn) { io.Copy(c, c); c.(*net.TCPConn).CloseWrite() })
			t.Run("plain", func(t *testing.T) { echoes(t, dial(t, c, echo), 3<<20) })
			t.Run("short", func(t *testing.T) { echoes(t, dial(t, c, echo), 5) })
			t.Run("name", func(t *testing.T) {
				echoes(t, dial(t, c, tunnel.Target{Addr: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), echo.Addr.Port()), Host: "localhost"}), 100)
			})
			t.Run("server first", func(t *testing.T) {
				to := listen(t, func(c net.Conn) { io.WriteString(c, "220 ready\r\n"); io.Copy(io.Discard, c) })
				b := make([]byte, 11)
				if _, err := io.ReadFull(dial(t, c, to), b); err != nil || string(b) != "220 ready\r\n" {
					t.Errorf("%q, %v", b, err)
				}
			})
			for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
				t.Run("inside "+tls.VersionName(version), func(t *testing.T) {
					cert, pool, _ := certificate(t, 0)
					to := listen(t, func(c net.Conn) {
						s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: version})
						io.Copy(s, s)
						s.CloseWrite()
					})
					for range 5 {
						echoes(t, tls.Client(dial(t, c, to), &tls.Config{ServerName: "example.com", RootCAs: pool}), 2<<20)
					}
				})
			}
			t.Run("refused", func(t *testing.T) {
				n := dial(t, c, tunnel.Target{Addr: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(freePort(t)))})
				if _, err := n.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
					t.Errorf("read %v", err)
				}
			})
			t.Run("UDP", func(t *testing.T) { udp(t, c.OpenUDP, 7200) })
			t.Run("many", func(t *testing.T) {
				var wait sync.WaitGroup
				for range 20 {
					wait.Go(func() { echoes(t, dial(t, c, echo), 100000) })
				}
				wait.Wait()
			})
		})
	}
}

// udp exchanges datagrams of up to most bytes with two servers from one
// socket.
func udp(t *testing.T, open func(context.Context, tunnel.Target) (tunnel.UDP, error), most int) {
	var servers []tunnel.Target
	for i := range 2 {
		p, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		go func() {
			b := make([]byte, 65535)
			for {
				n, from, err := p.ReadFrom(b)
				if err != nil {
					return
				}
				p.WriteTo(fmt.Appendf(nil, "%d %s %s", i, from, b[:n]), from)
			}
		}()
		servers = append(servers, tunnel.Target{Addr: p.LocalAddr().(*net.UDPAddr).AddrPort()})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	u, err := open(ctx, servers[0])
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	seen := ""
	for i := range 40 {
		to := servers[i%2]
		text := strings.Repeat("x", 1+i*most/40)
		if err := u.WriteTo([]byte(text), to); err != nil {
			t.Fatal(err)
		}
		u.SetReadDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 65535)
		n, from, err := u.ReadFrom(b)
		if err != nil || from != to.Addr {
			t.Fatalf("datagram %d from %s: %v", i, from, err)
		}
		var server int
		var source, back string
		fmt.Sscan(string(b[:n]), &server, &source, &back)
		if server != i%2 || back != text || (seen != "" && seen != source) {
			t.Fatalf("datagram %d: server %d saw %s, before %s, and %d bytes of %d", i, server, source, seen, len(back), len(text))
		}
		seen = source
	}
}

// TestStrangers has a wrong key or ID.
func TestStrangers(t *testing.T) {
	good := server(t, vless.Vision, "reality", false)
	try := func(cfg vless.Config) error {
		c, err := vless.New(cfg)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		n, err := c.DialTCP(ctx, tunnel.Target{Addr: netip.MustParseAddrPort("127.0.0.1:9")})
		if err != nil {
			return err
		}
		defer n.Close()
		n.SetDeadline(time.Now().Add(10 * time.Second))
		_, err = n.Read(make([]byte, 1))
		return err
	}
	key := good
	r := *good.Reality
	r.PublicKey[3] ^= 1
	key.Reality = &r
	short := good
	r2 := *good.Reality
	r2.ShortID = []byte{9}
	short.Reality = &r2
	for name, cfg := range map[string]vless.Config{"key": key, "short ID": short} {
		if err := try(cfg); !errors.Is(err, reality.ErrNotServer) {
			t.Errorf("a wrong %s: %v", name, err)
		}
	}
	id := good
	id.ID[0] ^= 1
	if err := try(id); err == nil || errors.Is(err, reality.ErrNotServer) {
		t.Errorf("a wrong ID: %v", err)
	}
}

// BenchmarkVLESS moves data from a server through Xray, which takes most of
// the time.
func BenchmarkVLESS(b *testing.B) {
	c, err := vless.New(server(b, vless.Vision, "reality", false))
	if err != nil {
		b.Fatal(err)
	}
	// Xray holds up the first connections while it studies the website.
	warm := dial(b, c, listen(b, func(c net.Conn) { io.WriteString(c, "x") }))
	warm.Read(make([]byte, 1))
	cert, pool, _ := certificate(b, 0)
	flood := func(w io.Writer) {
		buf := make([]byte, 128<<10)
		for {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}
	for _, inside := range []string{"plain", "TLS"} {
		b.Run(inside, func(b *testing.B) {
			to := listen(b, func(c net.Conn) {
				if inside == "TLS" {
					c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
				}
				io.ReadFull(c, make([]byte, 1))
				flood(c)
			})
			n := dial(b, c, to)
			if inside == "TLS" {
				n = tls.Client(n, &tls.Config{ServerName: "example.com", RootCAs: pool})
			}
			n.SetDeadline(time.Now().Add(time.Minute))
			n.Write([]byte{1})
			buf := make([]byte, 128<<10)
			b.SetBytes(int64(len(buf)))
			for b.Loop() {
				if _, err := io.ReadFull(n, buf); err != nil {
					b.Fatal(err)
				}
			}
			n.Close()
		})
	}
}
