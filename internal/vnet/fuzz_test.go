package vnet

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"splitwire/internal/link"
	"splitwire/internal/packet"
	"splitwire/internal/route"
	"splitwire/internal/tcp"
)

// FuzzPackets feeds the engine packets from both sides, with the checksums
// and addresses set right so that they get past the first checks.
func FuzzPackets(f *testing.F) {
	k := packet.NewKey(packet.UDP, netip.AddrPortFrom(home4, 5000), netip.MustParseAddrPort("1.1.1.1:53"))
	f.Add(packet.AppendUDP(nil, &k, []byte("hello")), false)
	k.Proto = packet.TCP
	b := make([]byte, 60)
	packet.PutIP(b, &k, 40)
	binary.BigEndian.PutUint16(b[20:], 5000)
	binary.BigEndian.PutUint16(b[22:], 443)
	b[32], b[33] = 10<<4, packet.SYN
	copy(b[40:], []byte{2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7})
	f.Add(b, true)
	inside, _ := link.Pipe(1500)
	near, _ := newWireGuard(f, "wg", home4)
	other, _ := link.Pipe(1500)
	router := New(Config{Device: other, Addr4: dns4, Direct: newStreams("direct"), Forward: true})
	f.Cleanup(router.Close)
	router.AddPackets("wg", near)
	router.SetPolicy(route.Policy{Tunnels: []route.Tunnel{{Name: "wg", Ranges: everything}}})
	ro := router.outbound("wg")
	e := New(Config{Device: inside, Addr4: home4, Addr6: home6, Direct: newStreams("direct"), DNS: NewResolver(dns4, netip.Addr{})})
	f.Cleanup(e.Close)
	e.AddPackets("wg", near)
	e.SetPolicy(route.Policy{Tunnels: []route.Tunnel{{Name: "wg", Ranges: everything}}, Direct: []netip.Prefix{netip.MustParsePrefix("1.0.0.0/8")}})
	o := e.outbound("wg")
	stack := tcp.New(tcp.Config{MTU: 1500, Send: func([]byte) {}})
	f.Fuzz(func(t *testing.T, b []byte, fix bool) {
		if len(b) > 1500 {
			return
		}
		b = append([]byte(nil), b...)
		var p packet.Packet
		if fix && p.Parse(b) == nil && p.Offset == 0 {
			p.SetSrc(home4)
			l4 := p.Transport()
			if (p.Proto == packet.TCP && len(l4) >= 20) || (p.Proto == packet.UDP && len(l4) >= 8) || (p.Proto == packet.ICMP && len(l4) >= 8) {
				packet.PutChecksum(l4, &p.Key)
			}
		}
		if p.Parse(b) == nil && !stack.Input(&p) && tcp.IsSYN(&p) {
			if c, err := stack.Accept(&p); err == nil {
				c.Complete()
				p.Data = append([]byte(nil), p.Data...)
				stack.Input(&p)
				c.Reset()
			}
		}
		e.fromTunnel(o, [][]byte{append([]byte(nil), b...)})
		e.fromApps([][]byte{append([]byte(nil), b...)})
		router.fromApps([][]byte{append([]byte(nil), b...)})
		router.fromTunnel(ro, [][]byte{b})
	})
}
