package hub

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/windows"

	"splitwire/internal/config"
	"splitwire/internal/firewall"
	"splitwire/internal/netcfg"
)

// Alone is the physical network for a tunnel that runs without the hub, as
// a proxy does.
type Alone struct {
	*links
	watcher *netcfg.PhysicalWatcher
	permits *firewall.Permits
	conn    *Connection
}

// ConnectAlone opens the tunnel c describes without an adapter.
func ConnectAlone(c *config.Config) (*Alone, *Connection, error) {
	a := &Alone{links: newLinks()}
	// The kill switch blocks what is outside the tunnels. Installing a
	// permit takes administrator rights, as the kill switch does.
	if windows.GetCurrentProcessToken().IsElevated() {
		exe, err := os.Executable()
		if err != nil {
			return nil, nil, err
		}
		if err := firewall.EnsureSublayers(); err != nil {
			return nil, nil, fmt.Errorf("register firewall sublayers: %w", err)
		}
		if a.permits, err = firewall.PermitEngine(0, nil, exe); err != nil {
			return nil, nil, fmt.Errorf("permit the proxy in the firewall: %w", err)
		}
	}
	ready := make(chan struct{})
	var err error
	a.watcher, err = netcfg.WatchPhysical(0, func(p netcfg.Physical) {
		a.follow(p)
		select {
		case <-ready:
			a.conn.moved()
		default:
		}
	})
	if err == nil {
		a.conn, err = a.Connect(c)
	}
	if err != nil {
		a.Close()
		return nil, nil, err
	}
	close(ready)
	return a, a.conn, nil
}

// Close ends the tunnel.
func (a *Alone) Close() {
	if a.watcher != nil {
		a.watcher.Close()
	}
	if a.conn != nil {
		a.conn.Close()
	}
	a.permits.Close()
}

// follow takes in where the physical network is now.
func (p *links) follow(n netcfg.Physical) {
	p.index[0].Store(n.V4.Index)
	p.index[1].Store(n.V6.Index)
	var servers []netip.Addr
	for _, l := range []netcfg.Link{n.V4, n.V6} {
		if l.LUID == 0 {
			continue
		}
		s, err := l.LUID.DNS()
		if err != nil {
			continue
		}
		for _, a := range s {
			// Windows lists the fec0 ones when an adapter has no IPv6
			// servers.
			if a = a.Unmap(); !slices.Contains(servers, a) && !strings.HasPrefix(a.String(), "fec0:0:0:ffff::") {
				servers = append(servers, a)
			}
		}
	}
	p.Set(servers, n.V6.Index != 0)
}

// aliases are the other paths that processes of the program at path run
// under: the file's final path, whatever links lead to it.
func aliases(path string) []string {
	if f := finalPath(path); f != "" && !strings.EqualFold(f, path) {
		return []string{f}
	}
	return nil
}

func finalPath(path string) string {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	f, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(f)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(f, &buf[0], uint32(len(buf)), 0)
	if err != nil || int(n) >= len(buf) {
		return ""
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)
}
