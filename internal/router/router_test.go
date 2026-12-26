//go:build linux

package router

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"splitwire/internal/config"
)

func TestParseUCI(t *testing.T) {
	got, err := parseUCI("package splitwire\n\nconfig splitwire 'main'\n\toption enabled '1'\n\tlist direct '10.0.0.0/8'\n\tlist direct \"a \\\"b\\\"\" # note\n" +
		"config tunnel tokyo\n  option mode include\n  option mode 'ex'clude\n  list device 'Living Room'\\''s TV'\n")
	want := []section{
		{"splitwire", "main", map[string][]string{"enabled": {"1"}, "direct": {"10.0.0.0/8", `a "b"`}}},
		{"tunnel", "tokyo", map[string][]string{"mode": {"exclude"}, "device": {"Living Room's TV"}}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%q, %v", got, err)
	}
	for _, bad := range []string{"option a b", "config", "config a 'b", "config a b\nlist x", "nonsense"} {
		if _, err := parseUCI(bad); err == nil {
			t.Errorf("%q has no error", bad)
		}
	}
}

func FuzzParseUCI(f *testing.F) {
	f.Add("config a 'b'\n\toption c \"d\\\"\"\n")
	f.Fuzz(func(t *testing.T, s string) { parseUCI(s) })
}

const server = "vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@server.example:443?security=tls"

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	text, _, err := config.FromLink(server)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"all", "tv", "off", "bad"} {
		write(n+".conf", text)
	}
	write("settings", "config splitwire main\n\toption kill_switch 0\n\tlist direct 10.0.0.0/8\n\tlist direct nas.example\n"+
		"config tunnel all\n\toption enabled 1\nconfig tunnel off\nconfig tunnel tv\n\toption enabled 1\n\toption mode include\n\tlist device tv\n"+
		"config tunnel bad\n\toption enabled 1\n\toption mode include\nconfig tunnel missing\n\toption enabled 1\n")
	s, err := Load(filepath.Join(dir, "settings"), dir)
	if err == nil || !strings.Contains(err.Error(), "bad: mode include needs a device") || !strings.Contains(err.Error(), "missing.conf") {
		t.Errorf("problems: %v", err)
	}
	if s.Options.KillSwitch || !s.Options.AllowLAN || len(s.Options.Direct) != 1 || len(s.DirectHosts) != 1 || s.Interfaces[0] != "br-lan" {
		t.Errorf("%+v", s)
	}
	if len(s.Tunnels) != 4 || s.Tunnels[2].Name != "bad" || s.Tunnels[2].Err == nil || s.Tunnels[3].Name != "missing" || s.Tunnels[0].Split || !s.Tunnels[1].Split || s.Tunnels[1].Config.Apps[0] != "tv" {
		t.Errorf("%+v", s.Tunnels)
	}
}
