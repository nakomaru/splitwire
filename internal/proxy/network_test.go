package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	xproxy "golang.org/x/net/proxy"
	"golang.zx2c4.com/wireguard/windows/conf"

	"splitwire/internal/config"
)

// loopbackIndex is the loopback interface's index, which stands in for a
// tunnel adapter.
func loopbackIndex(t *testing.T) uint32 {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 && i.Flags&net.FlagUp != 0 {
			return uint32(i.Index)
		}
	}
	t.Skip("no loopback interface")
	return 0
}

// A proxy on an adapter pins its TCP and UDP sockets to that interface and
// serves both through it.
func TestStartOn(t *testing.T) {
	web, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer web.Close()
	go http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s from %s", r.URL.Path, r.RemoteAddr)
	}))
	echo, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			echo.WriteToUDPAddrPort(buf[:n], from)
		}
	}()

	key, err := conf.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 127.0.0.1/32\n\n[Peer]\nPublicKey = %s\n"+
		"AllowedIPs = 0.0.0.0/0\n\n[SplitWire]\nProxy = %d\n", key, key.Public(), freePort(t))
	c, err := config.Parse(text, "adapter")
	if err != nil {
		t.Fatal(err)
	}
	p, err := StartOn(c, loopbackIndex(t))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	d, err := xproxy.SOCKS5("tcp", p.Listen().String(), nil, xproxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Dial: d.Dial}, Timeout: 10 * time.Second}
	resp, err := client.Get("http://" + web.Addr().String() + "/pinned")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.HasPrefix(body, []byte("hello /pinned from 127.0.0.1:")) {
		t.Fatalf("body %q", body)
	}

	ctl, err := net.DialTimeout("tcp", p.Listen().String(), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	ctl.SetDeadline(time.Now().Add(10 * time.Second))
	ctl.Write([]byte{5, 1, 0})
	var greet [2]byte
	if _, err := io.ReadFull(ctl, greet[:]); err != nil || greet[1] != 0 {
		t.Fatalf("greeting %v %v", greet, err)
	}
	ctl.Write([]byte{5, cmdUDPAssociate, 0, atypIPv4, 0, 0, 0, 0, 0, 0})
	var rep [3]byte
	if _, err := io.ReadFull(ctl, rep[:]); err != nil || rep[1] != repSuccess {
		t.Fatalf("reply %v %v", rep, err)
	}
	host, port, err := readAddr(ctl)
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.Dial("udp", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(10 * time.Second))
	dgram := appendAddr([]byte{0, 0, 0}, netip.MustParseAddrPort(echo.LocalAddr().String()))
	u.Write(append(dgram, "ping"...))
	buf := make([]byte, 2048)
	n, err := u.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], append(dgram, "ping"...)) {
		t.Fatalf("echo %x", buf[:n])
	}

	if peers, err := p.Peers(); peers != nil || err != nil {
		t.Fatalf("a proxy on an adapter reports peers %v %v", peers, err)
	}
}

// The pinning option goes on the socket; an interface that does not exist
// makes the connection fail instead of leaving through another one.
func TestStartOnMissingInterface(t *testing.T) {
	web, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer web.Close()
	key, err := conf.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 127.0.0.1/32\n\n[Peer]\nPublicKey = %s\n"+
		"AllowedIPs = 0.0.0.0/0\n\n[SplitWire]\nProxy = %d\n", key, key.Public(), freePort(t))
	c, err := config.Parse(text, "gone")
	if err != nil {
		t.Fatal(err)
	}
	p, err := StartOn(c, 0xfffffff0)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	d, err := xproxy.SOCKS5("tcp", p.Listen().String(), nil, xproxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := d.Dial("tcp", web.Addr().String()); err == nil {
		c.Close()
		t.Fatal("connected through an interface that does not exist")
	}
}
