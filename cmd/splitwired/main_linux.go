// Command splitwired runs SplitWire on a Linux router, such as one with
// OpenWrt.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"text/tabwriter"
	"time"

	"splitwire/internal/config"
	"splitwire/internal/hub"
	"splitwire/internal/router"
	"splitwire/internal/stats"
	"splitwire/internal/wgconf"
)

const usage = `splitwired runs SplitWire on a router.

  splitwired run             run the tunnels of the configuration; SIGHUP rereads it
  splitwired status [-json]  show the tunnels of the running service
  splitwired check           report problems of the configuration
  splitwired import NAME     save a tunnel's configuration or vless:// link from the standard input

Settings are in /etc/config/splitwire and tunnels in /etc/splitwire/NAME.conf.
`

var (
	settingsPath = "/etc/config/splitwire"
	tunnelDir    = "/etc/splitwire"
	socketPath   = "/var/run/splitwired.sock"
	adapter      = "splitwire0"
	paths        = router.OpenWrt
)

func main() {
	log.SetFlags(0)
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage); flag.PrintDefaults() }
	flag.StringVar(&settingsPath, "config", settingsPath, "settings `file`")
	flag.StringVar(&tunnelDir, "tunnels", tunnelDir, "`folder` of the tunnels")
	flag.StringVar(&socketPath, "socket", socketPath, "`file` that status answers on")
	flag.StringVar(&adapter, "adapter", adapter, "`name` of the network adapter")
	flag.StringVar(&paths.Resolv, "resolv", paths.Resolv, "`file` with the internet connection's DNS servers")
	flag.StringVar(&paths.Leases, "leases", paths.Leases, "`file` with the DHCP server's leases")
	flag.Parse()
	var err error
	switch args := flag.Args(); {
	case len(args) == 1 && args[0] == "run":
		err = run()
	case len(args) == 1 && args[0] == "status":
		err = status(false)
	case len(args) == 2 && args[0] == "status" && args[1] == "-json":
		err = status(true)
	case len(args) == 1 && args[0] == "check":
		_, err = router.Load(settingsPath, tunnelDir)
	case len(args) == 2 && args[0] == "import":
		err = importTunnel(args[1])
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func run() error {
	r, err := router.Open(adapter, paths)
	if err != nil {
		return err
	}
	defer r.Close()
	os.Remove(socketPath)
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		return err
	}
	defer l.Close()
	if err := os.Chmod(socketPath, 0o600); err != nil {
		return err
	}
	go answer(l, r)

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	for {
		s, err := router.Load(settingsPath, tunnelDir)
		if err != nil {
			log.Print(err)
		}
		// A file that cannot be read leaves the last settings in force.
		if s != nil {
			if err := r.Apply(s); err != nil {
				log.Print(err)
			}
		}
		if g := <-signals; g != syscall.SIGHUP {
			return nil
		}
		log.Print("Reading the settings again")
	}
}

// answer writes the state of the tunnels to whoever connects.
func answer(l net.Listener, r *router.Router) {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		json.NewEncoder(c).Encode(r.States())
		c.Close()
	}
}

func status(raw bool) error {
	c, err := net.Dial("unix", socketPath)
	if err != nil {
		return errors.New("splitwired is not running")
	}
	defer c.Close()
	if raw {
		_, err := io.Copy(os.Stdout, c)
		return err
	}
	var all []hub.State
	if err := json.NewDecoder(c).Decode(&all); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, s := range all {
		detail := s.Error
		if s.State == hub.StateUp {
			detail = "since " + s.Since.Local().Format("2006-01-02 15:04:05")
			for _, p := range s.Peers {
				detail += fmt.Sprintf(", %s received, %s sent", stats.Bytes(p.RxBytes), stats.Bytes(p.TxBytes))
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", s.Name, s.State, detail)
	}
	return w.Flush()
}

func importTunnel(name string) error {
	if !wgconf.ValidName(name) {
		return fmt.Errorf("%q cannot name a tunnel", name)
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return err
	}
	text := string(b)
	if config.IsLink(text) {
		if text, _, err = config.FromLink(text); err != nil {
			return err
		}
	}
	if _, err := config.Parse(text, name); err != nil {
		return err
	}
	if err := os.MkdirAll(tunnelDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(tunnelDir, name+".conf"), []byte(text), 0o600)
}
