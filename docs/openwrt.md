# SplitWire on an OpenWrt router

`splitwired` runs the same engine as the Windows app for every device behind
a router. A split follows devices instead of apps: a tunnel is for every
device, for some, or for all but some, and any number of tunnels run at
once. It needs OpenWrt 22.03 or later, whose firewall is nftables, and about
7 MB of storage.

## Install

On a computer with Go, in the repository:

```
go run ./tools/openwrtpkg -out <folder> arm64
```

`arm64` stands for the router's processor; others are `arm-7`, `mipsle`,
`mips` and `amd64`. Copy the result to the router and install it:

| Version | Commands on the router |
|---|---|
| up to 24.10, with opkg | `opkg install /tmp/splitwire_*.ipk` |
| 25.12 and later, with apk | `apk add kmod-tun ca-bundle`, then `tar -C / -xzf /tmp/splitwire_*.tar.gz`, `sh /etc/uci-defaults/60-splitwire`, `/etc/init.d/splitwire enable` and `/etc/init.d/splitwire start` |

LuCI then has **VPN, SplitWire**, with the settings and the tunnels.

## Configuration

`/etc/config/splitwire` holds the settings, and `/etc/splitwire/NAME.conf`
the tunnel of each `config tunnel NAME`: a WireGuard or AmneziaWG
configuration, a `[VLESS]` section as in [engine.md](engine.md), or a
`vless://` link alone.

```
config splitwire 'main'
	option enabled '1'
	option kill_switch '1'
	option allow_lan '1'
	list interface 'br-lan'
	list direct '192.0.2.0/24'

config tunnel 'tokyo'
	option enabled '1'
	option mode 'include'
	list device 'living-room-tv'
	list device '02:00:00:12:34:56'
	list device '192.168.1.4*'
```

A device is an address, a hardware address or the name it gave the router's
DHCP server, with `*` for any part. The router itself is `router`. Hardware
addresses hold for IPv6 too, where a device changes its addresses. Phones
use another hardware address for each network, and may change it when they
forget the network.

`splitwired status` shows the tunnels, and `splitwired check` the problems of
the configuration. `/etc/init.d/splitwire reload` applies changes; tunnels
that stay the same stay connected.

## How it fits into the router

- The adapter `splitwire0` and routing table 5357 carry what the engine
  decides about. Destinations that the main table knows better than by its
  default route stay there, so the local network never passes the engine.
- The engine's own packets carry the mark `0x5357`, which keeps them out of
  that table. Connections that arrive through an interface that is not
  listed get the same mark, so port forwards and remote access are answered
  the way they came.
- Each device's port gets one in the tunnel, the same for all destinations.
- The DNS server of the router keeps answering the network. Its own lookups
  go to the engine, which passes them to the tunnel for everyone, or to the
  internet connection's servers.
- A tunnel that is not connected blocks what it is for. With the kill switch
  on, traffic also stays blocked while the engine restarts after a crash, and
  so does everything that no other tunnel takes while a tunnel's settings or
  file have a problem. The system log names the problem.

## Limits

- Every packet passes the processor, and the engine copies it to user space.
  Hardware offloading does not apply, also not for direct connections while
  a tunnel for some devices runs.
- Lookups do not follow the device, because the router's DNS server asks for
  everyone.
- A device that has its own DNS settings, or DNS over HTTPS, bypasses the
  router's DNS server but not its tunnel.
