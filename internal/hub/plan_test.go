package hub

import (
	"net/netip"
	"reflect"
	"testing"

	"splitwire/internal/route"
)

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func addrs(s ...string) (out []netip.Addr) {
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestPlan(t *testing.T) {
	lan := addrs("192.168.1.1")
	full := Tunnel{Name: "full", Ranges: prefixes("0.0.0.0/0"), DNS: addrs("10.64.0.1")}
	office := Tunnel{Name: "office", Ranges: prefixes("10.9.0.0/16"), DNS: addrs("10.9.0.1"), Domains: []string{"office.example"}}
	game := Tunnel{Name: "game", Split: route.Include, Apps: []string{`C:\game.exe`}, Ranges: prefixes("0.0.0.0/0", "::/0"), DNS: addrs("10.5.0.1")}
	home := Tunnel{Name: "home", Split: route.Include, Apps: []string{`C:\tv.exe`}, Ranges: prefixes("0.0.0.0/0", "10.7.0.0/16")}
	rest := Tunnel{Name: "rest", Split: route.Exclude, Apps: []string{`C:\left.exe`}, Ranges: prefixes("0.0.0.0/0")}
	unread := Tunnel{Name: "unread", Unread: true}
	bare := Tunnel{Name: "bare", Ranges: prefixes("10.8.0.0/16")}
	direct := prefixes("203.0.113.0/24")
	for _, test := range []struct {
		name    string
		tunnels []Tunnel
		routes  int
		dns     map[string]string
		// decide maps an app and address to an outbound.
		decide map[[2]string]string
	}{
		{"nothing", nil, 0, nil, nil},
		{"one range", []Tunnel{bare}, 1, nil, nil},
		{"scoped", []Tunnel{office}, 1, map[string]string{"office.example": "office", "": route.Direct}, map[[2]string]string{{"", "10.9.1.1"}: "office", {"", "1.1.1.1"}: route.Direct}},
		// Always direct leaves 24 pieces of 0.0.0.0/0.
		{"full", []Tunnel{full, office}, 25, map[string]string{"office.example": "office", "": "full"},
			map[[2]string]string{{"", "10.9.1.1"}: "office", {"", "1.1.1.1"}: "full", {"", "2001:db8::1"}: route.Block, {"", "192.168.1.5"}: route.Direct}},
		{"include", []Tunnel{game}, 2, map[string]string{"": "game"},
			map[[2]string]string{{`C:\game.exe`, "203.0.113.5"}: "game", {"", "203.0.113.5"}: route.Direct, {"", "1.1.1.1"}: route.Direct, {`C:\game.exe`, "2001:db8::1"}: "game"}},
		{"all", []Tunnel{game, office, full}, 2, map[string]string{"office.example": "office", "": "full"},
			map[[2]string]string{{`C:\game.exe`, "1.1.1.1"}: "game", {"", "1.1.1.1"}: "full", {"", "203.0.113.5"}: route.Direct}},
		{"include with a range", []Tunnel{home}, 2, nil,
			map[[2]string]string{{`C:\tv.exe`, "1.1.1.1"}: "home", {"", "10.7.0.1"}: "home", {"", "1.1.1.1"}: route.Direct}},
		{"exclude beside a VPN", []Tunnel{full, rest}, 25, map[string]string{"": "full"},
			map[[2]string]string{{`C:\left.exe`, "1.1.1.1"}: "full", {"", "1.1.1.1"}: "rest"}},
		{"unread", []Tunnel{unread}, 25, nil,
			map[[2]string]string{{"", "1.1.1.1"}: route.Block, {"", "192.168.1.5"}: route.Direct, {"", "203.0.113.5"}: route.Direct}},
		{"unread beside others", []Tunnel{unread, rest, game}, 2, map[string]string{"": "game"},
			map[[2]string]string{{"", "1.1.1.1"}: "rest", {`C:\game.exe`, "1.1.1.1"}: "game", {`C:\left.exe`, "1.1.1.1"}: route.Block}},
	} {
		p := makePlan(test.tunnels, Options{KillSwitch: true, AllowLAN: true, Direct: direct}, lan)
		if len(p.Routes) != test.routes {
			t.Errorf("%s: %d routes, want %d: %v", test.name, len(p.Routes), test.routes, p.Routes)
		}
		var dns map[string]string
		for _, r := range p.dns {
			if dns == nil {
				dns = make(map[string]string)
			}
			dns[r.Suffix] = r.Outbound
			if len(r.Servers) == 0 {
				t.Errorf("%s: nobody answers %q", test.name, r.Suffix)
			}
		}
		if !reflect.DeepEqual(dns, test.dns) {
			t.Errorf("%s: DNS %v, want %v", test.name, dns, test.dns)
		}
		table := route.Compile(p.policy)
		for k, want := range test.decide {
			f := route.Flow{Dst: netip.AddrPortFrom(netip.MustParseAddr(k[1]), 443), App: route.App{Paths: []string{k[0]}}}
			if got := table.Decide(&f); got != want {
				t.Errorf("%s: %q to %s goes %s, want %s", test.name, k[0], k[1], got, want)
			}
		}
	}
	if p := makePlan([]Tunnel{unread}, Options{}, lan); len(p.Routes) != 0 {
		t.Errorf("without the kill switch a tunnel with a problem plans %v", p.Routes)
	}
	p := makePlan([]Tunnel{full}, Options{KillSwitch: true}, lan)
	f := route.Flow{Dst: netip.MustParseAddrPort("192.168.1.5:80")}
	if got := route.Compile(p.policy).Decide(&f); got != "full" {
		t.Errorf("the local network goes %s, though it is not allowed", got)
	}
}

// A connection whose app the system fails to name stays out of the open only
// where one of a listed app's would.
func TestPlanUnnamed(t *testing.T) {
	game := Tunnel{Name: "game", Split: route.Include, Apps: []string{"game"}, Ranges: prefixes("0.0.0.0/0")}
	rest := Tunnel{Name: "rest", Split: route.Exclude, Apps: []string{"left"}, Ranges: prefixes("0.0.0.0/0")}
	full := Tunnel{Name: "full", Ranges: prefixes("0.0.0.0/0")}
	direct := prefixes("203.0.113.0/24")
	for _, test := range []struct {
		name    string
		tunnels []Tunnel
		o       Options
		to      string
		want    string
	}{
		{"include", []Tunnel{game}, Options{}, "1.1.1.1", route.Block},
		{"local", []Tunnel{game}, Options{}, "192.168.1.5", route.Direct},
		{"always direct", []Tunnel{game}, Options{Direct: direct}, "203.0.113.5", route.Block},
		{"another tunnel", []Tunnel{game, full}, Options{}, "1.1.1.1", "full"},
		{"exclude", []Tunnel{rest}, Options{Direct: direct}, "203.0.113.5", route.Direct},
	} {
		p := makePlan(test.tunnels, test.o, nil)
		f := route.Flow{Dst: netip.AddrPortFrom(netip.MustParseAddr(test.to), 443), Unnamed: true}
		if got := route.Compile(p.policy).Decide(&f); got != test.want {
			t.Errorf("%s: %s, want %s", test.name, got, test.want)
		}
	}
}
