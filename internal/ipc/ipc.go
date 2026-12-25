// Package ipc is the protocol between the splitwire manager service and its
// clients: newline-delimited JSON over the named pipe \\.\pipe\splitwire.
package ipc

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"github.com/Microsoft/go-winio"

	"splitwire/internal/settings"
	"splitwire/internal/stats"
)

// PipeName is the manager's pipe.
const PipeName = `\\.\pipe\splitwire`

// ServiceName is the manager service.
const ServiceName = "splitwire"

// Operations.
const (
	OpStatus   = "status"   // reply with the current Status
	OpUp       = "up"       // bring Name up from Config as As
	OpDown     = "down"     // take Name down, or every tunnel when Name is empty
	OpWatch    = "watch"    // stream a Status on every change and periodically while tunnels run
	OpBoot     = "boot"     // Boot: bring the running tunnels back up when Windows starts
	OpLog      = "log"      // reply with recent manager log lines
	OpUsers    = "users"    // reread the users who may connect and reopen the pipe for them
	OpSettings = "settings" // save and apply Settings
	OpProxy    = "proxy"    // serve Name's proxy on Listen through its running adapter, or stop it when Listen is empty
)

// Ways a tunnel runs.
const (
	// AsSplit runs the tunnel through a network adapter for the apps its
	// Mode, include or exclude, picks. On SplitWire's own engine any number
	// run at once; on the drivers a new one replaces the running one.
	AsSplit = "split"
	// AsVPN runs the tunnel through a network adapter for every app, routed
	// by AllowedIPs. Any number run at once, each with its own addresses.
	AsVPN = "vpn"
	// AsProxy runs the tunnel in user space behind a local SOCKS5 and HTTP
	// proxy. Any number run at once.
	AsProxy = "proxy"
)

// Adapter reports whether a tunnel running as as has a network adapter.
func Adapter(as string) bool { return as == AsSplit || as == AsVPN }

// Request is one client request.
type Request struct {
	Op     string
	Name   string `json:",omitempty"`
	As     string `json:",omitempty"`
	Config string `json:",omitempty"`
	Boot   bool   `json:",omitempty"`
	// Listen is the address OpProxy serves the proxy on.
	Listen string `json:",omitempty"`
	// Settings are the machine-wide choices OpSettings saves.
	Settings *settings.Settings `json:",omitempty"`
}

// Tunnel states.
const (
	StateStarting = "starting"
	StateUp       = "up"
	StateStopping = "stopping"
	StateError    = "error"
)

// Tunnel describes one tunnel the manager runs or failed to start.
type Tunnel struct {
	Name  string
	As    string
	State string
	// Mode and Apps describe a Split VPN.
	Mode string `json:",omitempty"`
	Apps int    `json:",omitempty"`
	// Listen is the proxy's address, of a proxy or of a Split VPN or VPN
	// that also serves its proxy through its adapter.
	Listen string `json:",omitempty"`
	// ConfigHash identifies the configuration text the tunnel runs, so a
	// client can tell when the file on disk has changed since.
	ConfigHash string       `json:",omitempty"`
	Since      time.Time    `json:",omitempty"`
	Error      string       `json:",omitempty"`
	Peers      []stats.Peer `json:",omitempty"`
}

// Status describes the manager's tunnels, sorted by name.
type Status struct {
	Tunnels []Tunnel `json:",omitempty"`
	// Boot reports that the running tunnels come back up at boot.
	Boot bool `json:",omitempty"`
	// Users counts the users who may control the manager.
	Users int `json:",omitempty"`
	// Settings are the machine-wide choices in force.
	Settings settings.Settings
	// Driver describes the split tunnel driver in a reply to OpStatus, for
	// clients without the administrator rights to open it.
	Driver string `json:",omitempty"`
}

// Find returns the named tunnel, or nil.
func (s *Status) Find(name string) *Tunnel {
	for i := range s.Tunnels {
		if s.Tunnels[i].Name == name {
			return &s.Tunnels[i]
		}
	}
	return nil
}

// Running reports whether the tunnel is starting or up.
func (t *Tunnel) Running() bool {
	return t != nil && (t.State == StateStarting || t.State == StateUp)
}

// Proxying reports whether the running tunnel serves a proxy, as a proxy or
// beside its adapter.
func (t *Tunnel) Proxying() bool {
	return t.Running() && t.Listen != ""
}

// ConfigHash identifies configuration text.
func ConfigHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:8])
}

// Reply answers a request.
type Reply struct {
	Error  string   `json:",omitempty"`
	Status *Status  `json:",omitempty"`
	Log    []string `json:",omitempty"`
}

// Conn is a client connection.
type Conn struct {
	c   net.Conn
	r   *bufio.Reader
	enc *json.Encoder
}

// Dial connects to the manager.
func Dial(ctx context.Context) (*Conn, error) {
	c, err := winio.DialPipeContext(ctx, PipeName)
	if err != nil {
		return nil, err
	}
	return NewConn(c), nil
}

// NewConn wraps a pipe connection.
func NewConn(c net.Conn) *Conn {
	return &Conn{c: c, r: bufio.NewReaderSize(c, 64<<10), enc: json.NewEncoder(c)}
}

// Close closes the connection.
func (c *Conn) Close() error { return c.c.Close() }

// Send writes a value as one line.
func (c *Conn) Send(v any) error { return c.enc.Encode(v) }

// Receive reads one line into v.
func (c *Conn) Receive(v any) error {
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		return err
	}
	return json.Unmarshal(line, v)
}

// Call sends a request and waits for its reply. A reply carrying an error
// becomes the returned error.
func (c *Conn) Call(req Request) (*Reply, error) {
	if err := c.Send(req); err != nil {
		return nil, err
	}
	var rep Reply
	if err := c.Receive(&rep); err != nil {
		return nil, err
	}
	if rep.Error != "" {
		return &rep, fmt.Errorf("%s", rep.Error)
	}
	return &rep, nil
}

// Call dials the manager for a single request.
func Call(ctx context.Context, req Request) (*Reply, error) {
	c, err := Dial(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.Call(req)
}

// Listen opens the manager's pipe for SYSTEM, Administrators and the
// given users.
func Listen(userSIDs []string) (net.Listener, error) {
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	for _, sid := range userSIDs {
		sddl += "(A;;GRGW;;;" + sid + ")"
	}
	return winio.ListenPipe(PipeName, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		InputBufferSize:    64 << 10,
		OutputBufferSize:   64 << 10,
	})
}
