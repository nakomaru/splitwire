package vless

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseLink(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	base := "vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@server.example:8443?"
	s, name, err := ParseLink(base + "type=tcp&security=reality&encryption=none&pbk=" + key + "&fp=chrome&sni=www.example.com&sid=01ab&spx=%2F&flow=xtls-rprx-vision#My%20server")
	if err != nil {
		t.Fatal(err)
	}
	c := s.Config()
	if name != "My server" || c.Server != "server.example:8443" || c.Flow != Vision || c.Reality == nil || c.Reality.ServerName != "www.example.com" ||
		string(c.Reality.ShortID) != "\x01\xab" || c.ID[0] != 0x6b {
		t.Errorf("%q %+v %+v", name, c, c.Reality)
	}
	if s, _, err := ParseLink(base + "security=tls"); err != nil || s.Config().Reality != nil || s.Config().TLS.ServerName != "server.example" {
		t.Errorf("TLS: %+v, %v", s, err)
	}
	for link, want := range map[string]string{
		"https://example.com":                  "not a vless",
		base + "type=ws&security=tls":          "transport",
		base + "security=reality":              "PublicKey",
		base + "security=none":                 "Security",
		base + "security=tls&flow=other":       "Flow",
		base + "security=reality&pbk=short":    "32 bytes",
		base + "security=tls&encryption=mlkem": "encryption",
		"vless://x@server.example:1?":          "UUID",
		"vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@server.example?security=tls": "Server",
	} {
		if _, _, err := ParseLink(link); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", link, err, want)
		}
	}
}
