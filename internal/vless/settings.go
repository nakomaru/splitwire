package vless

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"splitwire/internal/reality"
	"splitwire/internal/tls13"
)

// Settings are a server's settings as text gives them.
type Settings struct {
	Host string
	Port uint16
	ID   ID
	Flow string
	// PublicKey is set for a REALITY server, and nil for one with TLS.
	PublicKey    []byte
	ShortID      []byte
	SignatureKey []byte
	// ServerName is the name the connection shows.
	ServerName string
	ALPN       []string
	QUIC       bool

	security string
}

// Keys lists the settings that Set takes.
var Keys = []string{"Link", "Server", "ID", "Flow", "Security", "ServerName", "PublicKey", "ShortID", "SignatureKey", "ALPN", "QUIC"}

// Set reads one setting.
func (s *Settings) Set(key, val string) (err error) {
	switch strings.ToLower(key) {
	case "link":
		_, err = s.setLink(val)
	case "server":
		err = s.setServer(val)
	case "id":
		s.ID, err = ParseID(val)
	case "flow":
		s.Flow = val
		if strings.EqualFold(val, "none") {
			s.Flow = ""
		}
	case "security":
		s.security = strings.ToLower(val)
	case "servername":
		s.ServerName = val
	case "publickey":
		s.PublicKey, err = key64(val, 32)
	case "shortid":
		if s.ShortID, err = hex.DecodeString(val); err != nil || len(s.ShortID) > 8 {
			err = errors.New("ShortID must be up to 16 hexadecimal digits")
		}
	case "signaturekey":
		s.SignatureKey, err = key64(val, 1952)
	case "alpn":
		s.ALPN = nil
		for _, p := range strings.Split(val, ",") {
			if p = strings.TrimSpace(p); p != "" {
				s.ALPN = append(s.ALPN, p)
			}
		}
	case "quic":
		switch strings.ToLower(val) {
		case "on":
			s.QUIC = true
		case "off":
			s.QUIC = false
		default:
			err = fmt.Errorf("QUIC must be on or off, not %q", val)
		}
	default:
		err = fmt.Errorf("unknown [VLESS] key %q", key)
	}
	return err
}

func (s *Settings) setServer(val string) error {
	host, port, err := net.SplitHostPort(val)
	if err != nil || host == "" {
		return fmt.Errorf("Server must be a host and port, not %q", val)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return fmt.Errorf("Server port must be 1 to 65535, not %q", port)
	}
	s.Host, s.Port = host, uint16(n)
	return nil
}

func key64(val string, size int) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(val), "="))
	if err != nil || len(b) != size {
		return nil, fmt.Errorf("the key is not %d bytes in base64", size)
	}
	return b, nil
}

// ParseLink reads a vless:// link, as servers' panels give them out, and
// returns the name after its #.
func ParseLink(link string) (*Settings, string, error) {
	s := new(Settings)
	name, err := s.setLink(link)
	if err != nil {
		return nil, "", err
	}
	return s, name, s.Check()
}

func (s *Settings) setLink(link string) (name string, err error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || !strings.EqualFold(u.Scheme, "vless") || u.User == nil {
		return "", errors.New("this is not a vless:// link")
	}
	if s.ID, err = ParseID(u.User.Username()); err != nil {
		return "", err
	}
	if err := s.setServer(u.Host); err != nil {
		return "", err
	}
	q := u.Query()
	switch t := q.Get("type"); t {
	case "", "tcp", "raw":
	default:
		return "", fmt.Errorf("the link uses the transport %q, and SplitWire has only TCP", t)
	}
	if h := q.Get("headerType"); h != "" && h != "none" {
		return "", fmt.Errorf("the link uses the header %q, which SplitWire does not have", h)
	}
	if e := q.Get("encryption"); e != "" && e != "none" {
		return "", errors.New("the link uses VLESS encryption, which SplitWire does not have")
	}
	for _, p := range []struct{ query, key string }{{"flow", "Flow"}, {"security", "Security"}, {"sni", "ServerName"}, {"pbk", "PublicKey"},
		{"sid", "ShortID"}, {"pqv", "SignatureKey"}, {"alpn", "ALPN"}} {
		if v := q.Get(p.query); v != "" {
			if err := s.Set(p.key, v); err != nil {
				return "", err
			}
		}
	}
	return u.Fragment, nil
}

// Check reports what is missing or does not fit together.
func (s *Settings) Check() error {
	switch s.security {
	case "":
		s.security = "tls"
		if s.PublicKey != nil {
			s.security = "reality"
		}
	case "reality", "tls":
	default:
		return fmt.Errorf("Security must be reality or tls, not %q", s.security)
	}
	if s.ServerName == "" && s.security == "tls" {
		if _, err := netip.ParseAddr(s.Host); err != nil {
			s.ServerName = s.Host
		}
	}
	switch {
	case s.Host == "":
		return errors.New("[VLESS] needs a Server")
	case s.ID == ID{}:
		return errors.New("[VLESS] needs an ID")
	case s.Flow != "" && s.Flow != Vision:
		return fmt.Errorf("Flow must be %s or none, not %q", Vision, s.Flow)
	case s.security == "reality" && s.PublicKey == nil:
		return errors.New("Security = reality needs the server's PublicKey")
	case s.ServerName == "":
		return errors.New("[VLESS] needs a ServerName")
	}
	return nil
}

// Reality reports whether the server uses REALITY.
func (s *Settings) Reality() bool { return s.security == "reality" }

// Config is the client's configuration, without the ways to reach the
// network.
func (s *Settings) Config() Config {
	c := Config{Server: net.JoinHostPort(s.Host, strconv.Itoa(int(s.Port))), ID: s.ID, Flow: s.Flow, QUIC: s.QUIC}
	if s.Reality() {
		c.Reality = &reality.Config{ServerName: s.ServerName, PublicKey: [32]byte(s.PublicKey), ShortID: s.ShortID, SignatureKey: s.SignatureKey}
		return c
	}
	alpn := s.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}
	c.TLS = tls13.Config{ServerName: s.ServerName, ALPN: slices.Clone(alpn)}
	return c
}
