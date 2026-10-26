package manager

import (
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"splitwire/internal/config"
	"splitwire/internal/ipc"
)

const tunnelBase = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.8.0.2/32

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
Endpoint = 203.0.113.7:51820
`

func parse(t *testing.T, text string) *config.Config {
	t.Helper()
	c, err := config.Parse(text, "test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClaims(t *testing.T) {
	warp := parse(t, tunnelBase+"AllowedIPs = 0.0.0.0/0, ::/0\n")
	if got := claims(warp, nil); len(got) != 2 {
		t.Fatalf("full tunnel claims %v", got)
	}
	// Always direct ranges leave the claims.
	got := claims(warp, []netip.Prefix{netip.MustParsePrefix("128.0.0.0/1")})
	if len(got) != 2 || got[0] != netip.MustParsePrefix("0.0.0.0/1") {
		t.Fatalf("full tunnel with Always direct claims %v", got)
	}
	// Include mode's default route carries only the Split VPN's apps.
	include := parse(t, tunnelBase+"AllowedIPs = 0.0.0.0/0, 10.1.0.0/16\n\n[SplitWire]\nMode = include\nApp = C:\\a.exe\n")
	got = claims(include, nil)
	if len(got) != 1 || got[0] != netip.MustParsePrefix("10.1.0.0/16") {
		t.Fatalf("include tunnel claims %v", got)
	}
	off := parse(t, strings.Replace(tunnelBase, "[Peer]", "Table = off\n\n[Peer]", 1)+"AllowedIPs = 0.0.0.0/0\n")
	if got := claims(off, nil); len(got) != 0 {
		t.Fatalf("Table = off claims %v", got)
	}
}

func TestConflict(t *testing.T) {
	running := map[string][]netip.Prefix{
		"WARP":   {netip.MustParsePrefix("0.0.0.0/0")},
		"Office": {netip.MustParsePrefix("10.0.0.0/8")},
	}
	// A narrower range beside a wider one is not a conflict: Windows picks
	// the most specific route.
	if name, p, ok := conflict(running, []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}); ok {
		t.Fatalf("nested range conflicts with %s on %s", name, p)
	}
	name, p, ok := conflict(running, []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24"), netip.MustParsePrefix("10.0.0.0/8")})
	if !ok || name != "Office" || p != netip.MustParsePrefix("10.0.0.0/8") {
		t.Fatalf("conflict = %s %s %v", name, p, ok)
	}
}

func TestReadEntries(t *testing.T) {
	split := tunnelBase + "AllowedIPs = 0.0.0.0/0\n\n[SplitWire]\nMode = exclude\nApp = C:\a.exe\n"
	entries := []bootEntry{
		{Name: "proxy", As: ipc.AsProxy, Config: tunnelBase + "AllowedIPs = 0.0.0.0/0\n"},
		{Name: "office", As: ipc.AsVPN, Config: split},
		{Name: "games", As: ipc.AsSplit, Config: split},
	}
	path := filepath.Join(t.TempDir(), runningFile)
	if err := writeBoot(path, entries); err != nil {
		t.Fatal(err)
	}
	got, err := readEntries(path)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, e := range got {
		order = append(order, e.Name+"="+e.As)
	}
	// The Split VPN starts first; a VPN whose file picks apps stays a VPN.
	if want := "games=split office=vpn proxy=proxy"; strings.Join(order, " ") != want {
		t.Fatalf("entries %v, want %s", order, want)
	}
}

// Two tunnels clash when they reach a common peer with one key; another key
// or another server is fine.
func TestSameSession(t *testing.T) {
	ip4 := parse(t, tunnelBase+"AllowedIPs = 0.0.0.0/0\n")
	ip6 := parse(t, strings.Replace(tunnelBase, "203.0.113.7", "[2001:db8::7]", 1)+"AllowedIPs = 0.0.0.0/0\n")
	if !sameSession(ip4, ip6) {
		t.Fatal("one key to one server over two endpoints does not clash")
	}
	otherKey := parse(t, strings.Replace(tunnelBase, "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
		"oK56DE9Ue9zK76rAc8pBl6opph+1v36lm7cXXsQKrQM=", 1)+"AllowedIPs = 0.0.0.0/0\n")
	if sameSession(ip4, otherKey) {
		t.Fatal("two keys to one server clash")
	}
	otherServer := parse(t, strings.Replace(tunnelBase, "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
		"TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=", 1)+"AllowedIPs = 0.0.0.0/0\n")
	if sameSession(ip4, otherServer) {
		t.Fatal("one key to two servers clashes")
	}

	m := &manager{tunnels: map[string]*running{"home-ip6": {as: ipc.AsSplit, cfg: ip6}}}
	if got := m.sameSessionLocked("home", ip4); got != "home-ip6" {
		t.Fatalf("clash found with %q", got)
	}
	// A tunnel switching how it runs does not clash with itself.
	if got := m.sameSessionLocked("home-ip6", ip6); got != "" {
		t.Fatalf("home-ip6 clashes with %q", got)
	}
}

// A tunnel connecting through its adapter brings the proxy it serves now or
// remembers, on its configuration's address when it has one.
func TestBesideAddress(t *testing.T) {
	none := netip.AddrPort{}
	a := netip.MustParseAddrPort("127.0.0.1:1083")
	b := netip.MustParseAddrPort("127.0.0.1:1090")
	for _, tc := range []struct {
		now, remembered, configured, want netip.AddrPort
	}{
		{none, none, a, none},
		{a, none, none, a},
		{none, a, none, a},
		{none, a, b, b},
		{a, none, b, b},
	} {
		if got := besideAddress(tc.now, tc.remembered, tc.configured); got != tc.want {
			t.Errorf("besideAddress(%v, %v, %v) = %v, want %v", tc.now, tc.remembered, tc.configured, got, tc.want)
		}
	}
}

func TestProxiesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), proxiesFile)
	got, err := readProxies(path)
	if err != nil || len(got) != 0 {
		t.Fatalf("missing file read as %v %v", got, err)
	}
	if err := writeProxies(path, map[string]string{"home": "127.0.0.1:1083"}); err != nil {
		t.Fatal(err)
	}
	got, err = readProxies(path)
	if err != nil || got["home"] != "127.0.0.1:1083" || len(got) != 1 {
		t.Fatalf("read back %v %v", got, err)
	}
}

// A watch ends when its client leaves, even while no status changes.
func TestWatchEndsWhenClientLeaves(t *testing.T) {
	m := &manager{watchers: make(map[chan ipc.Status]struct{})}
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.watch(ipc.NewConn(server))
	}()
	var st ipc.Status
	if err := ipc.NewConn(client).Receive(&st); err != nil {
		t.Fatal(err)
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch outlived its client")
	}
	if len(m.watchers) != 0 {
		t.Fatalf("%d watchers remain", len(m.watchers))
	}
}
