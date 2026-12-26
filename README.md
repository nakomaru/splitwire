# SplitWire

SplitWire is a VPN client and proxy for Windows with per-app split
tunneling. It runs tunnels from standard
[WireGuard](https://www.wireguard.com/) `.conf` files, and needs no
WireGuard app.

Each tunnel runs one of three ways:

- **Split VPN**: for the apps you pick, through a WireGuardNT network
  adapter. One tunnel is the Split VPN at a time, in one of two modes:
  - **include**: only the listed apps use the tunnel.
  - **exclude**: every app except the listed ones uses the tunnel.
- **VPN**: for every app, for the addresses in its `AllowedIPs`, as the
  WireGuard app does. Any number run at once, such as WARP for everything
  and an office VPN for `10.0.0.0/8`; the most specific range wins. A VPN
  without a default route whose `DNS` line also names domains, such as
  `DNS = 10.0.0.53, corp.example`, answers only for those domains, through
  the VPN; every other name goes to the usual DNS servers.
- **Proxy**: a local SOCKS5 and HTTP proxy, entirely in user space, for the
  apps you point at it. Any number run at once.

The Split VPN or a VPN can serve its proxy too, through its adapter and
over the same connection: turn on **Proxy** while it runs. One tunnel then
carries a game as the Split VPN and a browser or script through its proxy.
A WireGuard server answers one connection per key, so this is how one key
does both. SplitWire remembers the choice: the proxy comes back whenever
that tunnel connects as the Split VPN or a VPN, until you turn Proxy off.
A proxy that switches to the Split VPN or a VPN keeps serving, the same
way.

**SplitWire's own engine**, on the Overview page or with `splitwire settings
engine on`, runs tunnels in SplitWire itself instead of in the WireGuardNT
and split tunnel drivers. Any number of Split VPNs then run at once, each
with its own apps, and tunnels can use VLESS or AmneziaWG's disguise beside
plain WireGuard; see [docs/engine.md](docs/engine.md). The same engine runs
on [Android](docs/android.md) and on [OpenWrt routers](docs/openwrt.md).

Traffic none of them takes goes out directly. Each tunnel connects straight
to its own server, never through another tunnel.

## Install

Download `splitwire-amd64.exe`, or `splitwire-arm64.exe` for an ARM PC,
from [Releases](https://github.com/nakomaru/splitwire/releases) and
double-click it. Setup asks for administrator rights once, then SplitWire
lives in the notification area and updates itself.

## Tunnels

Tunnels are files in `%APPDATA%\splitwire`. **Add** in the window imports
them from the WireGuard app, a file, a `vless://` link, or a QR code in an
image file, on the clipboard or on the screen; creates a free Cloudflare WARP tunnel; or
starts an empty one. Split tunneling settings go in a
`[SplitWire]` section, which the window edits; see
[example.conf](example.conf):

| Key | Values | Default |
|---|---|---|
| `Mode` | `include` or `exclude`, for the Split VPN | `full`: not a Split VPN |
| `App` | path to an app; `%VAR%` and `*` globs allowed; repeatable | |
| `Proxy` | port, or address and port | picked from 1080 up |

The **Details** tab edits a tunnel's WireGuard settings, those of its
interface or of one peer at a time: keys, addresses, DNS servers, listen
port, MTU, endpoint, keepalive and allowed IPs, and adds and removes peers.
It checks each field as you type, and Save writes only the fields that
changed, keeping the file's comments. **Exclude private IPs** takes the
local network's private ranges out of a peer that carries every address.
**Test**, beside MTU, pings the peer's endpoint over IPv4 or IPv6 with
packets that may not be split, finds the largest that arrives, and fills in
the MTU that fits it. A tunnel to a VLESS server has its own fields there
instead: server, ID, security, website and keys. SplitWire never runs `PreUp`, `PostUp`, `PreDown` or
`PostDown` scripts, and says so when a tunnel has them.

## Overview

The window's Overview, at the top of the tunnel list, shows where traffic
goes, as Windows routes it, including ranges that lie inside another
tunnel's and which one wins. It holds the settings for every tunnel:

- **Kill switch**: while a VPN carries every address, blocks traffic outside
  the tunnels, so nothing leaks if it drops. On at first.
- **Allow the local network**: lets the kill switch pass the LAN.
- **Use only the tunnels' DNS servers**: while a tunnel sets DNS servers,
  blocks every other DNS server. On at first.
- **SplitWire's own engine**: runs tunnels without the drivers, for several
  Split VPNs at once. Off at first; applies when a tunnel connects.
- **Always direct**: see below.

## Proxies

Point an app's SOCKS5 or HTTP proxy setting at `127.0.0.1` and the tunnel's
port; for Chrome and Edge, launch them with
`--proxy-server=socks5://127.0.0.1:1080`. In Firefox, also turn on "Proxy
DNS when using SOCKS v5".

## Always direct

Destinations on the Always direct list, in the Overview, never go through a
VPN, whatever ranges the VPNs carry: for example, an office VPN server that
another VPN client reaches from a virtual machine. List address ranges,
addresses or host names; names are looked up when a tunnel connects. An
include mode Split VPN's apps still reach them through the Split VPN. From
a shell:

```
splitwire direct add 203.0.113.0/24 vpn.office.example
```

## Command line

```
splitwire import                 # copy tunnels from the WireGuard app
splitwire qr code.png            # import a tunnel from a QR code; also --clipboard or --screen
splitwire connect home           # connect a tunnel in the service, as the app does
splitwire connect warp --proxy   # ... as a proxy
splitwire connect home --proxy   # home runs as the Split VPN: serve its proxy too
splitwire connect home --split --proxy
                                 # connect as the Split VPN with its proxy
splitwire disconnect home --proxy
                                 # stop only that proxy
splitwire disconnect warp        # disconnect it
splitwire status                 # tunnels, peers and the split tunnel driver
splitwire settings               # the Overview's settings
splitwire settings allowlan on   # change one
splitwire proxy warp             # run a tunnel as a proxy until Ctrl+C
splitwire help                   # every command
```

`connect`, `disconnect`, `direct`, `settings` and `status` go through the
SplitWire service and need no administrator rights, so scripts and agents
can use them. Commands that change the system ask for administrator rights; from a
console without a window, such as a script runner's, where no one sees the
prompt, they fail at once and say so.

The installed copy is `%ProgramFiles%\splitwire\bin\splitwire.exe`.

## Updates

SplitWire updates itself, and installs only updates signed by its author.
Running tunnels disconnect briefly during an update and reconnect.

## Limits

- Include mode cuts listed apps off from the local network.
- Two VPNs cannot carry the same range.
- Two tunnels with one key cannot connect to the same server at once: the
  server sends every reply to whichever spoke last. SplitWire refuses the
  second; serve the first one's proxy instead, or give each its own key.
- A tunnel's `DNS` servers resolve names for every app, including the ones
  split tunneling leaves out.
- Apps keep existing connections' routes, so start the tunnel first.
- Proxies work only for apps with proxy settings, and take no password.
- The Split VPN cannot run while the Mullvad VPN app runs: the split tunnel
  driver takes one controller at a time.

## Uninstalling

**Uninstall SplitWire...** in the menu, or `splitwire cleanup`, removes
everything except your tunnel files and the Overview's settings, which a
later install picks up again. Either can go too: in the menu, or with
`--configs` and `--settings`.

## Building and releasing

`.\build.ps1` builds `splitwire.exe`. To release, raise the version in
`main.go` and `winres\winres.json`, run `go generate`, commit and push,
then run `.\release.ps1 -Publish` in a console, which builds, signs with
`keys\release.key` after asking for its passphrase, and creates the GitHub
release. The key is an OpenSSH private key, gitignored; keep a backup.
`go run ./tools/sign passphrase` sets or changes its passphrase.

## Licenses and trademarks

SplitWire is under the [MIT license](LICENSE). `internal/firewall` and `internal/netcfg/mtu.go` are adapted from
[wireguard-windows](https://git.zx2c4.com/wireguard-windows/) (MIT). The
split tunnel driver is Mullvad's
[win-split-tunnel](https://github.com/mullvad/win-split-tunnel), which
SplitWire downloads at run time and does not redistribute.

SplitWire is an independent project, not made, endorsed or sponsored by the
WireGuard project, Jason A. Donenfeld, Mullvad or Cloudflare. "WireGuard"
and the "WireGuard" logo are registered trademarks of Jason A. Donenfeld.
