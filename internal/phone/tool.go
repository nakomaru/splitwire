//go:build linux

package phone

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"splitwire/internal/config"
	"splitwire/internal/wgconf"
)

// Question is what the app asks about one configuration.
type Question struct {
	Op   string `json:"op"` // check, edit, new, direct
	Text string `json:"text,omitempty"`
	Mode string `json:"mode,omitempty"`
	// Apps are the split's entries, or those of Always direct.
	Apps []string `json:"apps,omitempty"`
}

// Answer describes the configuration, after the change that was asked for.
type Answer struct {
	Error string `json:"error,omitempty"`
	// Name is the one that a link gives its server.
	Name string `json:"name,omitempty"`
	Text string `json:"text,omitempty"`
	// Kind is WireGuard, AmneziaWG or VLESS, and Server its first server.
	Kind   string   `json:"kind,omitempty"`
	Server string   `json:"server,omitempty"`
	Mode   string   `json:"mode,omitempty"`
	Apps   []string `json:"apps,omitempty"`
}

// Tool answers the question on r. The app's screens use it, so that only
// one side knows how configurations read.
func Tool(r io.Reader, w io.Writer) error {
	var q Question
	if err := json.NewDecoder(r).Decode(&q); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(reply(&q))
}

func reply(q *Question) (a Answer) {
	text := strings.ReplaceAll(strings.TrimPrefix(q.Text, "\uFEFF"), "\r\n", "\n")
	switch q.Op {
	case "check":
		if link := strings.TrimSpace(text); config.IsLink(link) {
			var err error
			if text, a.Name, err = config.FromLink(link); err != nil {
				a.Error = err.Error()
				return a
			}
		}
	case "edit":
		text = config.SetValue(text, "Mode", q.Mode, q.Mode == config.ModeFull.String())
		text = config.SetApps(text, q.Apps)
	case "direct":
		if _, err := config.ParseDirect(q.Apps); err != nil {
			a.Error = err.Error()
		}
		return a
	case "new":
		k := wgconf.NewPrivateKey()
		a.Text = fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = \nDNS = \n\n[Peer]\nPublicKey = \nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = \n", k)
		return a
	default:
		a.Error = "unknown question " + q.Op
		return a
	}
	a.Text = text
	c, err := parse("", text)
	if err != nil {
		a.Error = err.Error()
		return a
	}
	a.Kind, a.Mode, a.Apps = "WireGuard", c.Mode.String(), c.Apps
	switch {
	case c.VLESS != nil:
		a.Kind = "VLESS"
	case c.Disguise != nil:
		a.Kind = "AmneziaWG"
	}
	for _, p := range c.WG.Peers {
		if !p.Endpoint.IsEmpty() {
			a.Server = p.Endpoint.String()
			break
		}
	}
	return a
}
