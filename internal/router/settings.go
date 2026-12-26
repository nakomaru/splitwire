//go:build linux

package router

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"splitwire/internal/config"
	"splitwire/internal/hub"
	"splitwire/internal/vnet"
)

// Settings are what the router's configuration asks for.
type Settings struct {
	Options hub.Options
	Tunnels []hub.Wanted
	// Direct are host names of the Always direct list, whose addresses
	// follow the network's DNS.
	DirectHosts []string
	// Interfaces are the adapters of the local network.
	Interfaces []string
}

// Self is the name that the router itself has among the devices.
const Self = "router"

// Load reads the configuration file at path, and the tunnels it names from
// the folder dir. A tunnel with a problem comes back as an error too, beside
// the settings of the others.
func Load(path, dir string) (*Settings, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sections, err := parseUCI(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s := &Settings{Options: hub.Options{KillSwitch: true, AllowLAN: true}}
	enabled := true
	var problems []error
	for i := range sections {
		c := &sections[i]
		switch c.kind {
		case "splitwire":
			enabled = c.on("enabled", true)
			s.Options.KillSwitch = c.on("kill_switch", true)
			s.Options.AllowLAN = c.on("allow_lan", true)
			s.Interfaces = append(s.Interfaces, c.options["interface"]...)
			d, err := config.ParseDirect(c.options["direct"])
			if err != nil {
				problems = append(problems, err)
				continue
			}
			s.Options.Direct, s.DirectHosts = d.Prefixes, d.Hosts
		case "tunnel":
			if !c.on("enabled", false) {
				continue
			}
			w, err := loadTunnel(c, dir)
			if err != nil {
				problems = append(problems, fmt.Errorf("%s: %w", c.name, err))
				w = &hub.Wanted{Name: c.name, Err: err, Key: err.Error()}
			}
			s.Tunnels = append(s.Tunnels, *w)
		}
	}
	if len(s.Interfaces) == 0 {
		s.Interfaces = []string{"br-lan"}
	}
	if !enabled {
		s.Tunnels = nil
	}
	return s, errors.Join(problems...)
}

// loadTunnel reads the tunnel that a section names. The section's mode and
// devices win over those of the tunnel's file.
func loadTunnel(c *section, dir string) (*hub.Wanted, error) {
	b, err := os.ReadFile(filepath.Join(dir, c.name+".conf"))
	if err != nil {
		return nil, err
	}
	text := string(b)
	if link := strings.TrimSpace(text); config.IsLink(link) {
		if text, _, err = config.FromLink(link); err != nil {
			return nil, err
		}
	}
	t, err := config.Parse(text, c.name)
	if err != nil {
		return nil, err
	}
	switch mode := strings.ToLower(c.get("mode")); mode {
	case "":
	case "everyone":
		t.Mode = config.ModeFull
	case "include", "exclude":
		t.Mode = config.ModeInclude
		if mode == "exclude" {
			t.Mode = config.ModeExclude
		}
		t.Apps = c.options["device"]
		if len(t.Apps) == 0 {
			return nil, fmt.Errorf("mode %s needs a device", mode)
		}
	default:
		return nil, fmt.Errorf("mode is everyone, include or exclude, not %q", mode)
	}
	for _, a := range t.Apps {
		if strings.Contains(a, "/") {
			return nil, fmt.Errorf("a device is an address, a hardware address or a name, with * for any part, not %q", a)
		}
	}
	key := fmt.Sprintf("%q %q %s", b, t.Apps, t.Mode)
	return &hub.Wanted{Config: t, Split: t.Mode != config.ModeFull, Key: key}, nil
}

// resolveServers reads the DNS servers of a resolv.conf.
func resolveServers(path string) []netip.Addr {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(f[1]); err == nil && !a.IsLoopback() && a != hub.Resolver {
			out = append(out, a)
		}
	}
	return out
}

var _ vnet.AppFinder = (*devices)(nil)
