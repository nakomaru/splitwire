# The SplitWire engine

The engine carries every app's traffic through one network adapter and
decides, connection by connection, where it goes: out directly, through any
tunnel, or nowhere. Any number of tunnels split at once, and a tunnel can
speak any protocol, because the decision and the protocol both live in the
SplitWire process instead of in a driver.

What needs no decision stays out of the adapter. With only VPNs connected,
the routes send in their ranges and nothing else. A Split VPN needs every
app's traffic, so while one runs, direct connections pass through too.

```
 apps ── adapter ── packets ── flow table ──┬── packet tunnel (WireGuard)
                                │           ├── TCP and UDP ends ── stream tunnel (VLESS)
                       app lookup, rules    ├── TCP and UDP ends ── direct
                                            └── blocked
```

## What is SplitWire's own

| Part | Source |
|---|---|
| Packet handling, flow table, rules, app lookup, DNS | own code |
| TCP and UDP ends | own code |
| WireGuard, VLESS, TLS 1.3 and REALITY | own code |
| Ciphers, hashes and key exchange | Go's `crypto` and `golang.org/x/crypto` |
| Network adapter driver | Wintun, signed by the WireGuard project |

Windows loads only drivers that Microsoft has signed, so the adapter is the
one part that has to come from elsewhere. Wintun hands over whole IP packets
and knows no protocol, so it limits nothing. Ciphers come from Go because
they are audited, constant time and written in assembly for each processor.

WireGuardNT and Mullvad's split tunnel driver stay as optional paths. In
tests, wireguard-go, gVisor and Xray are the other end of the wire.

## Packages

| Package | Holds |
|---|---|
| `internal/link` | `Device`, the adapter: IP packets in batches. Wintun on Windows, a TUN on Linux for tests, a pipe in memory |
| `internal/packet` | parsing, checksums, address rewriting |
| `internal/tcp` | TCP connections over IP packets, both ways round |
| `internal/route` | rules: which outbound a flow takes |
| `internal/tunnel` | the interfaces a tunnel implements, and the direct outbound |
| `internal/wg` | the WireGuard protocol |
| `internal/tls13` | a TLS 1.3 client that looks like Chrome's |
| `internal/reality`, `internal/vless` | VLESS over REALITY or TLS |
| `internal/udpio` | UDP sockets that send and receive in batches |
| `internal/vnet` | the engine: flow table, forwarding, DNS |
| `internal/procs` | which program owns a connection, and who started it |
| `internal/wgconf` | reads WireGuard configurations |
| `internal/hub` | the engine for a whole system: which routes and DNS a set of tunnels needs, connecting them again after a failure, and the setup of Windows |
| `internal/router`, `cmd/splitwired` | the engine on a Linux router: network setup, devices in the place of apps; see [openwrt.md](openwrt.md) |
| `internal/phone`, `cmd/splitwire-android` | the engine beside the Android app; see [android.md](android.md) |

Every package but the Wintun device, the Windows app lookup and the
Windows part of `internal/hub` builds and runs its tests on Linux.

## Using it

`splitwire settings engine on` runs WireGuard tunnels on the engine from the
next time they connect. VLESS tunnels and WireGuard tunnels with AmneziaWG's
settings always use it, because the drivers cannot run them. Once one tunnel
uses the engine, every tunnel that connects joins it: two adapters that both
carry everything would compete for the default route.

A tunnel to a VLESS server is a `.conf` file with a `[VLESS]` section in
place of `[Interface]` and `[Peer]`:

```
[VLESS]
Link = vless://...

[SplitWire]
Mode = include
App = C:\Games\game.exe
```

| Key | Meaning |
|---|---|
| `Link` | a `vless://` link, which sets the ones below at once |
| `Server` | host and port |
| `ID` | the user's UUID |
| `Flow` | `xtls-rprx-vision` or `none` |
| `Security` | `reality` or `tls`; `reality` when there is a `PublicKey` |
| `ServerName` | the website whose name the connection shows |
| `PublicKey`, `ShortID`, `SignatureKey` | REALITY's keys; the last is ML-DSA-65 |
| `ALPN` | protocols to offer over TLS |
| `QUIC` | `on` lets apps use UDP port 443 |
| `DNS`, `AllowedIPs` | as in `[Interface]` and `[Peer]`; by default 1.1.1.1 and 1.0.0.1, and every address |

AmneziaWG's `Jc`, `Jmin`, `Jmax`, `S1` to `S4` and `H1` to `H4` go into
`[Interface]`, as in its own files.

## Two kinds of tunnel

A tunnel implements `tunnel.Packets` or `tunnel.Streams`.

**Packets** carry whole IP packets, as WireGuard does. The engine rewrites
the adapter's address to the tunnel's, fixes the checksums and passes the
packet on. TCP stays end to end between the app and the server, so nothing
in the middle buffers it, and connections from the tunnel reach the app too.

**Streams** open connections, as VLESS and the direct outbound do. The
engine ends the app's TCP connection itself and copies bytes. It answers an
app's SYN only once the far connection stands, so an app sees a refused or
unreachable server as it would without SplitWire.

A new protocol implements one of the two and registers a configuration
section. Nothing else changes.

## Flows

A flow is a protocol with its two addresses and ports. The first packet of a
flow looks up the app and asks the rules for an outbound, away from the
packet loop: the packets that arrive meanwhile wait in the flow. Later
packets cost one map lookup.

A flow keeps its outbound while the rules stay the same. A change of the
rules, or a tunnel that connects or goes, ends the flows that belong
elsewhere from then on, and the app's next packet starts them anew. A
blocked app therefore gets through as soon as its tunnel is up.

## Apps

The engine asks Windows which process owns a flow's local port. A rule
matches the process or any of its ancestors, so a launcher covers its games,
also after it has closed. The engine looks at the running processes once a
second, so it misses a launcher that lives shorter than that.

When Windows fails to name the app of a TCP or UDP flow, and an include
tunnel's apps would not go direct to the same place, the flow is blocked and
the log says so. The engine asks again when the app goes on trying.
Unrelated apps can be hit too. Two kinds of flow have no app even when
Windows answers, and follow the rules for apps that are on no list: pings,
and what no socket of the computer owns, as with a virtual machine behind
its address translation. A chosen app's pings therefore go outside its
tunnel, and so would a datagram whose socket closes before the engine looks.

Most DNS queries come from the Windows DNS service on behalf of other
processes, so rules cannot tell apps apart by them. The engine answers DNS
itself and picks a server by name instead.

## Rules

Rules are tried in order, and the first match wins:

1. An include tunnel's apps go through that tunnel. Any number of tunnels
   include apps, each its own. Private addresses go direct when the local
   network is allowed. Ranges other than the default route are for every
   app, as rule 3 has them.
2. Always direct destinations go direct.
3. Of the VPNs, and the exclude tunnels whose list lacks the app, the one
   with the most specific range for the destination takes it. Between equal
   ranges an exclude tunnel comes before a VPN, which gets the apps that it
   leaves out.
4. Everything else goes direct.

## Leaving the engine

The engine's own sockets must not enter its adapter. Each binds to the
physical interface that carries the default route, and moves when that
changes. When no physical interface has a route, connections fail; they
never fall back into the adapter.

## Failure

- While the process runs and a tunnel is down, the flows its rules give it
  are blocked, never sent direct. That also holds when Windows refuses a
  route as the tunnel connects.
- On Android and OpenWrt, a tunnel whose configuration has a problem may be
  for anything. With the kill switch on, everything that no other tunnel
  takes is blocked until the tunnel is corrected or turned off.
- When the process dies, Windows removes the adapter and its routes, and
  apps use the physical network. The kill switch, whose filters outlive a
  crash only if they are persistent, decides whether that is allowed.
- The engine drops packets when a queue is full and never waits for a slow
  tunnel on the packet loop.

## Tests

Each protocol package has unit tests, a test against an independent
implementation, and a benchmark:

- `internal/wg` against wireguard-go
- `internal/tcp` against gVisor and the Linux kernel, with loss, reordering
  and delay added
- `internal/tls13` against Go's `crypto/tls` and OpenSSL
- `internal/reality` and `internal/vless` against Xray, and the disguise of
  `internal/wg` against AmneziaWG, in the separate module `oracle`, which
  keeps both out of SplitWire's own dependencies

`go test ./internal/...` runs the first ones, and `go test` in `oracle` the
others.

`tools/enginecheck` tries the engine on a real adapter of a Windows PC, with
addresses that are set aside for documentation, and measures its speed. It
needs administrator rights:

```
go run ./tools/enginecheck -dir <folder for wintun.dll> -internet
```

## Limits

- An app that binds its sockets to the physical network's address or
  interface goes around the adapter, and so around its tunnel. The kill
  switch stops that while a VPN carries every address, and not beside
  include tunnels alone.
- A VLESS server does not say whether it reached a destination. An app sees
  its connection open and then break where it would see a refusal.
- Through VLESS, apps reach UDP port 443 only when the tunnel allows QUIC.
  Browsers use TCP instead, which is faster inside a TCP tunnel.
- VLESS runs over plain TCP connections to its server. XHTTP, which passes
  through content delivery networks, is not implemented.
- The disguise follows AmneziaWG up to version 2: junk, padding, type ranges
  and decoys. The header protection of version 3 is not implemented.
- A REALITY server whose key does not match gets a closed connection. Xray
  goes on to browse the website, so that an observer sees a visitor.
