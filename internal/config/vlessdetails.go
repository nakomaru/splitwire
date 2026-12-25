package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"splitwire/internal/vless"
)

// Keys of VLESSDetails' settings that WireGuard tunnels lack.
const (
	KeyServer       = "Server"
	KeyID           = "ID"
	KeyFlow         = "Flow"
	KeySecurity     = "Security"
	KeyServerName   = "ServerName"
	KeyShortID      = "ShortID"
	KeySignatureKey = "SignatureKey"
	KeyALPN         = "ALPN"
	KeyQUIC         = "QUIC"
)

// Values of VLESSDetails' Security.
const (
	SecurityReality = "reality"
	SecurityTLS     = "tls"
)

// VLESSDetails are the settings of a [VLESS] section as text, for editing
// them one at a time.
type VLESSDetails struct {
	Server, ID, ServerName, PublicKey, ShortID, SignatureKey, ALPN, DNS, AllowedIPs string
	// Security is SecurityReality or SecurityTLS.
	Security string
	// Vision reports the flow that keeps TLS from being encrypted twice.
	Vision bool
	QUIC   bool
}

// VLESSDetailsOf formats the settings of c, a tunnel to a VLESS server. DNS
// servers and ranges that are the defaults come out empty.
func VLESSDetailsOf(c *Config) VLESSDetails {
	s := c.VLESS
	d := vlessDetails(s)
	i := c.WG.Interface
	if !slices.Equal(i.DNS, defaultDNS) || len(i.DNSSearch) > 0 {
		var dns []string
		for _, a := range i.DNS {
			dns = append(dns, a.String())
		}
		d.DNS = strings.Join(append(dns, i.DNSSearch...), ", ")
	}
	if ranges := c.WG.Peers[0].AllowedIPs; !slices.Equal(ranges, defaultRanges) {
		d.AllowedIPs = joinPrefixes(ranges)
	}
	return d
}

func vlessDetails(s *vless.Settings) VLESSDetails {
	b64 := base64.RawURLEncoding.EncodeToString
	d := VLESSDetails{
		Server: net.JoinHostPort(s.Host, strconv.Itoa(int(s.Port))), ID: s.ID.String(), ServerName: s.ServerName,
		PublicKey: b64(s.PublicKey), ShortID: hex.EncodeToString(s.ShortID), SignatureKey: b64(s.SignatureKey),
		ALPN: strings.Join(s.ALPN, ", "), Security: SecurityTLS, Vision: s.Flow == vless.Vision, QUIC: s.QUIC,
	}
	if s.Reality() {
		d.Security = SecurityReality
	}
	return d
}

// settings lists d as the lines of a [VLESS] section. A setting that does
// not apply or that is the default is empty.
func (d VLESSDetails) settings() [][2]string {
	flow, quic := "none", ""
	if d.Vision {
		flow = vless.Vision
	}
	if d.QUIC {
		quic = "on"
	}
	out := [][2]string{{KeyServer, d.Server}, {KeyID, d.ID}, {KeyFlow, flow}, {KeySecurity, d.Security}, {KeyServerName, d.ServerName}}
	if d.Security == SecurityReality {
		out = append(out, [2]string{KeyPublicKey, d.PublicKey}, [2]string{KeyShortID, d.ShortID}, [2]string{KeySignatureKey, d.SignatureKey}, [2]string{KeyALPN, ""})
	} else {
		out = append(out, [2]string{KeyPublicKey, ""}, [2]string{KeyShortID, ""}, [2]string{KeySignatureKey, ""}, [2]string{KeyALPN, d.ALPN})
	}
	return append(out, [2]string{KeyQUIC, quic}, [2]string{KeyDNS, d.DNS}, [2]string{KeyAllowedIPs, d.AllowedIPs})
}

// Clean checks d and returns it in canonical form, with the problems of the
// fields that have one.
func (d VLESSDetails) Clean() (VLESSDetails, []DetailError) {
	var errs []DetailError
	fail := func(key string, err error) { errs = append(errs, DetailError{-1, key, err}) }
	for _, v := range []*string{&d.Server, &d.ID, &d.ServerName, &d.PublicKey, &d.ShortID, &d.SignatureKey, &d.ALPN} {
		*v = strings.TrimSpace(*v)
	}
	s := new(vless.Settings)
	for _, kv := range d.settings() {
		key, val := kv[0], kv[1]
		switch key {
		case KeyDNS, KeyAllowedIPs:
			continue
		}
		if val == "" {
			switch key {
			case KeyServer:
				fail(key, errors.New("enter the server's host and port"))
			case KeyID:
				fail(key, errors.New("enter the ID the server gave you"))
			case KeyPublicKey:
				if d.Security == SecurityReality {
					fail(key, errors.New("enter the server's key"))
				}
			case KeyServerName:
				_, err := netip.ParseAddr(s.Host)
				if d.Security == SecurityReality || s.Host != "" && err == nil {
					fail(key, errors.New("enter the name of a website"))
				}
			}
			continue
		}
		if err := s.Set(key, val); err != nil {
			fail(key, err)
		}
	}
	list := func(key string, v *string, clean func(string) (string, error)) {
		out, err := clean(strings.TrimSpace(*v))
		if err != nil {
			fail(key, err)
			return
		}
		*v = out
	}
	list(KeyDNS, &d.DNS, cleanDNS)
	list(KeyAllowedIPs, &d.AllowedIPs, cleanPrefixes(true))
	if len(errs) > 0 || s.Check() != nil {
		return d, errs
	}
	out := vlessDetails(s)
	out.DNS, out.AllowedIPs = d.DNS, d.AllowedIPs
	return out, nil
}

// ApplyVLESS writes the settings of d that differ from old into text's
// first [VLESS] section. Both are clean. A Link setting gives way to the
// settings it stands for.
func ApplyVLESS(text string, old, d VLESSDetails) string {
	lines, nl := lineSplit(text)
	keys, _, _ := sectionSettings(lines, vlessSection)
	links := keys["link"]
	lines = without(lines, links)
	was, now := old.settings(), d.settings()
	for i, kv := range now {
		if len(links) > 0 || was[i][1] != kv[1] {
			lines = setSection(lines, vlessSection, kv[0], kv[1])
		}
	}
	return strings.Join(lines, nl)
}

// setSection sets key = val in the first of text's sections with the given
// header, or drops the key when val is empty.
func setSection(lines []string, section, key, val string) []string {
	keys, _, last := sectionSettings(lines, section)
	at := keys[strings.ToLower(key)]
	switch {
	case val == "":
		return without(lines, at)
	case len(at) > 0:
		lines[at[0]] = key + " = " + val
		return without(lines, at[1:])
	}
	return insertAt(lines, last+1, []string{key + " = " + val})
}

// FromLink turns a vless:// link into configuration text, and returns the
// name the link gives the server.
func FromLink(link string) (text, name string, err error) {
	s, name, err := vless.ParseLink(link)
	if err != nil {
		return "", "", err
	}
	var b strings.Builder
	b.WriteString("[VLESS]\n")
	for _, kv := range vlessDetails(s).settings() {
		if kv[1] != "" {
			b.WriteString(kv[0] + " = " + kv[1] + "\n")
		}
	}
	return b.String(), name, nil
}

// IsLink reports whether text is a link that FromLink takes.
func IsLink(text string) bool {
	return len(text) > 8 && strings.EqualFold(text[:8], "vless://")
}
