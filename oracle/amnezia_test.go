package oracle

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"

	"splitwire/internal/packet"
	"splitwire/internal/wg"
)

func datagram(src, dst netip.Addr, i, size int) []byte {
	k := packet.NewKey(packet.UDP, netip.AddrPortFrom(src, 1000), netip.AddrPortFrom(dst, 2000))
	b := make([]byte, 8+size)
	binary.BigEndian.PutUint64(b, uint64(i))
	return packet.AppendUDP(nil, &k, b)
}

// TestAmneziaWG exchanges disguised messages with AmneziaWG.
func TestAmneziaWG(t *testing.T) {
	a, z := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	disguise := wg.Disguise{Junk: 4, JunkMin: 40, JunkMax: 90, Padding: [4]int{15, 33, 20, 12},
		Types: [4]wg.Range{{From: 100, To: 2000}, {From: 3000, To: 4000}, {From: 5000, To: 5000}, {From: 1 << 31, To: 1<<31 + 5}}}
	for _, weStart := range []bool{true, false} {
		t.Run(fmt.Sprintf("we start %t", weStart), func(t *testing.T) {
			ours, theirs := wg.NewPrivateKey(), wg.NewPrivateKey()
			port := freePort(t)
			got := make(chan []byte, 100)
			peer := wg.PeerConfig{PublicKey: theirs.Public(), AllowedIPs: []netip.Prefix{netip.PrefixFrom(z, 32)}}
			if weStart {
				peer.Endpoint = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
			}
			us, err := wg.New(wg.Config{PrivateKey: ours, Peers: []wg.PeerConfig{peer}, Disguise: disguise, Deliver: func(pkts [][]byte) {
				for _, p := range pkts {
					got <- bytes.Clone(p)
				}
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer us.Close()
			tun := tuntest.NewChannelTUN()
			them := device.NewDevice(tun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "amnezia: "))
			defer them.Close()
			pub := ours.Public()
			conf := fmt.Sprintf("private_key=%s\nlisten_port=%d\njc=3\njmin=50\njmax=80\ns1=15\ns2=33\ns3=20\ns4=12\nh1=100-2000\nh2=3000-4000\nh3=5000\nh4=%d-%d\npublic_key=%s\nallowed_ip=%s/32\n",
				hex.EncodeToString(theirs[:]), port, uint32(1<<31), uint32(1<<31+5), hex.EncodeToString(pub[:]), a)
			if !weStart {
				conf += fmt.Sprintf("endpoint=127.0.0.1:%d\n", us.Port())
			}
			if err := them.IpcSet(conf); err != nil {
				t.Fatal(err)
			}
			them.Up()
			wait := func(c <-chan []byte, want []byte) {
				t.Helper()
				select {
				case p := <-c:
					if !bytes.Equal(p, want) {
						t.Fatal("the packet changed")
					}
				case <-time.After(10 * time.Second):
					t.Fatal("no packet")
				}
			}
			for i := range 200 {
				there, back := datagram(a, z, i, i*7%1200), datagram(z, a, i, i*5%1200)
				for step := range 2 {
					if weStart == (step == 0) {
						us.Send([][]byte{there})
						wait(tun.Inbound, there)
					} else {
						tun.Outbound <- back
						wait(got, back)
					}
				}
			}
		})
	}
}
