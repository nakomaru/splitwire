package wgconf

import (
	"strings"
	"testing"
)

const example = `# Home
[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.8.0.2/24, fd00::2
address = 10.8.0.2/24
DNS = 10.8.0.1, corp.example
MTU = 1420 # small
PostUp = echo a # b

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
Endpoint = [2001:db8::1]:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = off
`

func TestParse(t *testing.T) {
	c, err := Parse(example, "home")
	if err != nil {
		t.Fatal(err)
	}
	i, p := c.Interface, c.Peers[0]
	if len(i.Addresses) != 2 || i.Addresses[1].String() != "fd00::2/128" || len(i.DNS) != 1 || i.DNSSearch[0] != "corp.example" ||
		i.MTU != 1420 || i.PostUp != "echo a # b" {
		t.Errorf("%+v", i)
	}
	if p.Endpoint.Host != "2001:db8::1" || p.Endpoint.String() != "[2001:db8::1]:51820" || len(p.AllowedIPs) != 2 {
		t.Errorf("%+v", p)
	}
	// Keys from the documentation of wg.
	if got := i.PrivateKey.Public().String(); got != "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=" {
		t.Errorf("public key %s", got)
	}
	for change, want := range map[[2]string]string{
		{"MTU = 1420", "MTU = 100"}:            `line 7: MTU is a number from 576 to 65535, not "100"`,
		{"[2001:db8::1]", "2001:db8::1"}:       "line 12: brackets hold",
		{"fd00::2", "fd00::x"}:                 "line 4: ",
		{"0.0.0.0/0,", "0.0.0.0/0,,"}:          "line 13: two commas",
		{"PrivateKey = y", "PrivateKey = "}:    "line 3: a key is",
		{"PrivateKey", "# PrivateKey"}:         "needs a PrivateKey",
		{"PublicKey", "# PublicKey"}:           "needs a PublicKey",
		{"[Interface]", ""}:                    "comes before any section",
		{"Endpoint", "Endpont"}:                `no setting "endpont"`,
		{"PostUp = echo a", "PostUp echo a #"}: "line 8: missing '='",
	} {
		if _, err := Parse(strings.Replace(example, change[0], change[1], 1), "x"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", change[1], err, want)
		}
	}
	for name, want := range map[string]bool{"home": true, "a.b": true, "nul": false, "com1.x": false, "a b": false, ".a": false, "": false, strings.Repeat("a", 33): false, "console": true} {
		if ValidName(name) != want {
			t.Errorf("ValidName(%q) = %v", name, !want)
		}
	}
}
