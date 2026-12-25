package config

import (
	"strings"
	"testing"
)

const vlessText = "[VLESS]\nLink = vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@server.example:443?security=tls&flow=xtls-rprx-vision#Home\n"

func TestVLESS(t *testing.T) {
	c, err := Parse(vlessText+"DNS = 9.9.9.9\n\n[SplitWire]\nMode = include\nApp = C:\\a.exe\n", "v")
	if err != nil {
		t.Fatal(err)
	}
	if !c.NeedsEngine() || c.VLESS.Host != "server.example" || c.WG.Interface.DNS[0].String() != "9.9.9.9" || !c.HasDefaultRoute() || c.Mode != ModeInclude {
		t.Errorf("%+v", c)
	}
	// The text for the service keeps the section.
	text, err := c.WithExpandedApps()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := Parse(text, "v"); err != nil || again.VLESS == nil || len(again.Apps) != 1 {
		t.Errorf("%q: %+v, %v", text, again, err)
	}
	for text, want := range map[string]string{
		"[VLESS]\nServer = a.example:443\n":                "needs an ID",
		vlessText + "[Interface]\nAddress = 10.0.0.2/32\n": "not both",
		vlessText + "Nonsense = 1\n":                       "unknown [VLESS] key",
		"[VLESS]\nServer = a.example\n":                    "host and port",
	} {
		if _, err := Parse(text, "v"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}

func TestAmneziaWG(t *testing.T) {
	const text = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.8.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 20\nH1 = 5-9\n\n" +
		"[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 0.0.0.0/0\n"
	c, err := Parse(text, "a")
	if err != nil {
		t.Fatal(err)
	}
	if !c.NeedsEngine() || c.Disguise.Junk != 4 || c.Disguise.Padding[0] != 20 || c.Disguise.Types[0].To != 9 {
		t.Errorf("%+v", c.Disguise)
	}
	out, err := c.WithExpandedApps()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := Parse(out, "a"); err != nil || again.Disguise == nil || again.Disguise.Junk != 4 {
		t.Errorf("%q: %v", out, err)
	}
	if _, err := Parse(strings.Replace(text, "S1 = 20", "S1 = x", 1), "a"); err == nil || !strings.Contains(err.Error(), "line 7") {
		t.Errorf("a broken setting: %v", err)
	}
}
