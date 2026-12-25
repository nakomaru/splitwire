// Package wgconf reads WireGuard configurations as wg-quick writes them.
package wgconf

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Key is a private, public or preshared key.
type Key [32]byte

// Endpoint is where a peer listens.
type Endpoint struct {
	Host string
	Port uint16
}

// Config is a tunnel.
type Config struct {
	Name      string
	Interface Interface
	Peers     []Peer
}

// Interface is the tunnel's own end.
type Interface struct {
	PrivateKey Key
	Addresses  []netip.Prefix
	ListenPort uint16
	MTU        uint16
	DNS        []netip.Addr
	// DNSSearch are the domains on the DNS lines.
	DNSSearch []string
	// The scripts of wg-quick.
	PreUp, PostUp, PreDown, PostDown string
	// TableOff leaves the routes to the user.
	TableOff bool
}

// Peer is a far end.
type Peer struct {
	PublicKey    Key
	PresharedKey Key
	AllowedIPs   []netip.Prefix
	Endpoint     Endpoint
	// PersistentKeepalive is in seconds.
	PersistentKeepalive uint16
}

// String is the endpoint as a configuration has it.
func (e Endpoint) String() string {
	if strings.Contains(e.Host, ":") {
		return fmt.Sprintf("[%s]:%d", e.Host, e.Port)
	}
	return fmt.Sprintf("%s:%d", e.Host, e.Port)
}

// IsEmpty reports whether the peer has no endpoint.
func (e Endpoint) IsEmpty() bool { return e.Host == "" }

// String is the key in base64.
func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// IsZero reports whether the key is not set.
func (k Key) IsZero() bool { return k == Key{} }

// Public is the public key of a private one.
func (k Key) Public() Key {
	p, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		return Key{}
	}
	return Key(p.PublicKey().Bytes())
}

// ParseKey reads a key in base64.
func ParseKey(s string) (Key, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return Key{}, fmt.Errorf("a key is 32 bytes in base64, not %q", s)
	}
	return Key(b), nil
}

// NewPrivateKey makes a private key.
func NewPrivateKey() Key {
	k := NewPresharedKey()
	k[0] &= 248
	k[31] = k[31]&127 | 64
	return k
}

// NewPresharedKey makes a preshared key.
func NewPresharedKey() (k Key) {
	rand.Read(k[:])
	return k
}

// Names that Windows keeps for devices.
var reserved = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)`)

var name = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,32}$`)

// ValidName reports whether s can name a tunnel, which is also the name of
// its file and its adapter.
func ValidName(s string) bool {
	return name.MatchString(s) && !reserved.MatchString(s) && !strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".")
}

// Parse reads the configuration of the tunnel called name. Errors about a
// line begin with its number.
func Parse(text, name string) (*Config, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("%q cannot name a tunnel", name)
	}
	c := &Config{Name: name}
	const (
		none = iota
		inInterface
		inPeer
	)
	in, private := none, false
	for i, line := range strings.Split(text, "\n") {
		fail := func(err error) (*Config, error) { return nil, fmt.Errorf("line %d: %w", i+1, err) }
		code, _, _ := strings.Cut(line, "#")
		code = strings.TrimSpace(code)
		key, val, ok := strings.Cut(code, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if slices.Contains([]string{"preup", "postup", "predown", "postdown"}, key) {
			// A script may have a # of its own.
			_, val, _ = strings.Cut(line, "=")
		}
		val = strings.TrimSpace(val)
		switch {
		case code == "":
			continue
		case key == "[interface]" && !ok:
			in = inInterface
			continue
		case key == "[peer]" && !ok:
			in = inPeer
			c.Peers = append(c.Peers, Peer{})
			continue
		case !ok:
			return fail(fmt.Errorf("missing '=' in %q", code))
		case in == none:
			return fail(fmt.Errorf("%q comes before any section", code))
		case val == "":
			return fail(fmt.Errorf("%q has no value", code))
		}
		var err error
		if in == inInterface {
			err = c.Interface.set(key, val)
			private = private || key == "privatekey"
		} else {
			err = c.Peers[len(c.Peers)-1].set(key, val)
		}
		if err != nil {
			return fail(err)
		}
	}
	if !private {
		return nil, errors.New("[Interface] needs a PrivateKey")
	}
	for _, p := range c.Peers {
		if p.PublicKey.IsZero() {
			return nil, errors.New("every [Peer] needs a PublicKey")
		}
	}
	return c, nil
}

func (i *Interface) set(key, val string) (err error) {
	switch key {
	case "privatekey":
		i.PrivateKey, err = ParseKey(val)
	case "listenport":
		i.ListenPort, err = number(val, 0, 65535, "ListenPort")
	case "mtu":
		i.MTU, err = number(val, 576, 65535, "MTU")
	case "address":
		i.Addresses, err = prefixes(i.Addresses, val)
	case "dns":
		var all []string
		if all, err = list(val); err != nil {
			return err
		}
		for _, s := range all {
			if a, err := netip.ParseAddr(s); err != nil {
				i.DNSSearch = append(i.DNSSearch, s)
			} else if !slices.Contains(i.DNS, a) {
				i.DNS = append(i.DNS, a)
			}
		}
	case "preup":
		i.PreUp = val
	case "postup":
		i.PostUp = val
	case "predown":
		i.PreDown = val
	case "postdown":
		i.PostDown = val
	case "table":
		i.TableOff = val == "off"
		if _, nerr := strconv.ParseUint(val, 10, 32); nerr != nil && !slices.Contains([]string{"off", "auto", "main"}, val) {
			err = fmt.Errorf("Table is off, auto, main or a number, not %q", val)
		}
	default:
		err = fmt.Errorf("[Interface] has no setting %q", key)
	}
	return err
}

func (p *Peer) set(key, val string) (err error) {
	switch key {
	case "publickey":
		p.PublicKey, err = ParseKey(val)
	case "presharedkey":
		p.PresharedKey, err = ParseKey(val)
	case "allowedips":
		p.AllowedIPs, err = prefixes(p.AllowedIPs, val)
	case "persistentkeepalive":
		if val == "off" {
			val = "0"
		}
		p.PersistentKeepalive, err = number(val, 0, 65535, "PersistentKeepalive")
	case "endpoint":
		p.Endpoint, err = ParseEndpoint(val)
	default:
		err = fmt.Errorf("[Peer] has no setting %q", key)
	}
	return err
}

func number(s string, from, to int, what string) (uint16, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < from || n > to {
		return 0, fmt.Errorf("%s is a number from %d to %d, not %q", what, from, to, s)
	}
	return uint16(n), nil
}

func list(s string) ([]string, error) {
	var out []string
	for item := range strings.SplitSeq(s, ",") {
		if item = strings.TrimSpace(item); item == "" {
			return nil, fmt.Errorf("two commas in a row in %q", s)
		}
		out = append(out, item)
	}
	return out, nil
}

// prefixes adds the ranges in s to have, each once. An address stands for
// itself alone.
func prefixes(have []netip.Prefix, s string) ([]netip.Prefix, error) {
	all, err := list(s)
	if err != nil {
		return nil, err
	}
	for _, item := range all {
		p, err := netip.ParsePrefix(item)
		if err != nil {
			a, err := netip.ParseAddr(item)
			if err != nil {
				return nil, fmt.Errorf("%q is not an address or a range", item)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !slices.Contains(have, p) {
			have = append(have, p)
		}
	}
	return have, nil
}

// ParseEndpoint reads a host and port, with an IPv6 address in brackets.
func ParseEndpoint(s string) (Endpoint, error) {
	bad := fmt.Errorf("Endpoint is a host and port, not %q", s)
	i := strings.LastIndexByte(s, ':')
	if i < 1 {
		return Endpoint{}, bad
	}
	host := s[:i]
	port, err := number(s[i+1:], 0, 65535, "the port")
	if err != nil {
		return Endpoint{}, bad
	}
	if strings.ContainsAny(host, ":[]") {
		inner, ok := strings.CutPrefix(host, "[")
		inner, ok2 := strings.CutSuffix(inner, "]")
		a, err := netip.ParseAddr(inner)
		if !ok || !ok2 || err != nil || !a.Is6() {
			return Endpoint{}, fmt.Errorf("brackets hold an IPv6 address, not %q", host)
		}
		host = inner
	}
	return Endpoint{host, port}, nil
}
