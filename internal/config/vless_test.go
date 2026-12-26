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

func TestVLESSDetails(t *testing.T) {
	key := strings.Repeat("A", 43)
	link := "vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@server.example:443?type=tcp&security=reality&sni=www.example.com&pbk=" + key + "&sid=01ab&flow=xtls-rprx-vision#My%20server"
	text, name, err := FromLink(link)
	if err != nil || name != "My server" {
		t.Fatalf("%q, %v", name, err)
	}
	want := "[VLESS]\nServer = server.example:443\nID = 6ba7b810-9dad-11d1-80b4-00c04fd430c8\nFlow = xtls-rprx-vision\nSecurity = reality\n" +
		"ServerName = www.example.com\nPublicKey = " + key + "\nShortID = 01ab\n"
	if text != want {
		t.Errorf("a link became\n%s", text)
	}
	details := func(text string) VLESSDetails {
		t.Helper()
		c, err := Parse(text, "v")
		if err != nil {
			t.Fatalf("%v in\n%s", err, text)
		}
		return VLESSDetailsOf(c)
	}
	old := details(text)
	if clean, errs := old.Clean(); clean != old || len(errs) > 0 {
		t.Errorf("a file's settings are not clean: %+v, %v", clean, errs)
	}
	// The link and the settings that it stands for are the same tunnel.
	linked := "[VLESS]\n# mine\nLink = " + link + "\nDNS = 9.9.9.9\n\n[SplitWire]\nProxy = 1080\n"
	was := details(linked)
	now := was
	now.Server, now.DNS, now.QUIC = "[2001:db8::1]:8443", "", true
	edited := ApplyVLESS(linked, was, now)
	if got := details(edited); got != now {
		t.Errorf("%+v, want %+v, in\n%s", got, now, edited)
	}
	if strings.Contains(edited, "Link") || !strings.Contains(edited, "# mine\n") || !strings.HasSuffix(edited, "\n\n[SplitWire]\nProxy = 1080\n") {
		t.Errorf("an edit made\n%s", edited)
	}
	// One change touches one line.
	tls := old
	tls.Security, tls.ALPN = SecurityTLS, "h2"
	if got := ApplyVLESS(text, old, tls); details(got).Security != SecurityTLS || strings.Contains(got, "PublicKey") {
		t.Errorf("switching to TLS made\n%s", got)
	}
	other := old
	other.ID = "6ba7b811-9dad-11d1-80b4-00c04fd430c8"
	if got := ApplyVLESS(text, old, other); got != strings.Replace(text, "6ba7b810", "6ba7b811", 1) {
		t.Errorf("a new ID made\n%s", got)
	}
	_, errs := VLESSDetails{Security: SecurityReality, ShortID: "xyz", DNS: "?"}.Clean()
	var bad []string
	for _, e := range errs {
		bad = append(bad, e.Key)
	}
	if got := strings.Join(bad, " "); got != "Server ID ServerName PublicKey ShortID DNS" {
		t.Errorf("problems with %s", got)
	}
}
