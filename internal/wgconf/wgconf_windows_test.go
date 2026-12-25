package wgconf

import (
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/windows/conf"
)

// TestAgainstWireGuard reads damaged configurations with the parser of
// WireGuard's own app too.
func TestAgainstWireGuard(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	bits := []string{"", " ", "=", ",", "#", ":", "[", "]", "/", "0", "9", "Table = off", "Table = 12", "ListenPort = 51820", "DNS = 1.1.1.1, a", "[Peer]", "x"}
	read, both := 0, 0
	for range 20000 {
		lines := strings.Split(example, "\n")
		for range r.IntN(3) {
			i := r.IntN(len(lines))
			l := lines[i]
			switch at := r.IntN(len(l) + 1); r.IntN(4) {
			case 0:
				lines[i] = l[:at] + bits[r.IntN(len(bits))] + l[at:]
			case 1:
				lines[i] = l[at:]
			case 2:
				lines[i] = l[:at]
			case 3:
				lines[i] = bits[r.IntN(len(bits))]
			}
		}
		text := strings.Join(lines, "\n")
		ours, err := Parse(text, "x")
		theirs, terr := conf.FromWgQuick(text, "x")
		if (err == nil) != (terr == nil) {
			t.Fatalf("ours: %v, theirs: %v, for\n%s", err, terr, text)
		}
		if both++; err != nil {
			continue
		}
		read++
		theirs.DeduplicateNetworkEntries()
		i := theirs.Interface
		want := Interface{Key(i.PrivateKey), i.Addresses, i.ListenPort, i.MTU, i.DNS, i.DNSSearch, i.PreUp, i.PostUp, i.PreDown, i.PostDown, i.TableOff}
		if !reflect.DeepEqual(ours.Interface, want) {
			t.Fatalf("ours %+v\ntheirs %+v\nfor\n%s", ours.Interface, want, text)
		}
		for n, p := range theirs.Peers {
			want := Peer{Key(p.PublicKey), Key(p.PresharedKey), p.AllowedIPs, Endpoint(p.Endpoint), p.PersistentKeepalive}
			if !reflect.DeepEqual(ours.Peers[n], want) {
				t.Fatalf("ours %+v\ntheirs %+v\nfor\n%s", ours.Peers[n], want, text)
			}
		}
	}
	t.Logf("%d of %d are valid", read, both)
}
