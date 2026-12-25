// Command splitwire is a VPN client for Windows with per-app split
// tunneling. Started without arguments from Explorer, it is the
// notification area app; from a shell, it is the command line.
package main

//go:generate go run ./tools/mkicon winres/icon.ico
//go:generate go run github.com/tc-hib/go-winres@v0.3.3 make --in winres/winres.json --arch amd64,arm64 --out rsrc

import (
	"context"
	"errors"
	"fmt"
	"image"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"splitwire/internal/bootstrap"
	"splitwire/internal/config"
	"splitwire/internal/console"
	"splitwire/internal/elevate"
	"splitwire/internal/engine"
	"splitwire/internal/firewall"
	"splitwire/internal/ipc"
	"splitwire/internal/logx"
	"splitwire/internal/manager"
	"splitwire/internal/netcfg"
	"splitwire/internal/proxy"
	"splitwire/internal/qr"
	"splitwire/internal/settings"
	"splitwire/internal/shortcut"
	"splitwire/internal/stats"
	"splitwire/internal/stdriver"
	"splitwire/internal/tray"
	"splitwire/internal/update"
	"splitwire/internal/userconf"
	"splitwire/internal/warp"
	"splitwire/internal/wgimport"
)

const version = "0.5.3"

const usage = `SplitWire ` + version + ` - a VPN client with per-app split tunneling

Usage:
  splitwire                             Open the app and its window (also by double-clicking)
  splitwire import [--force] [name...]  Copy tunnels from the WireGuard app
  splitwire connect <tunnel> [--split|--vpn] [--proxy]
                                        Connect a tunnel in the SplitWire service, as the app does:
                                        as the Split VPN when its Mode picks apps, as a VPN
                                        otherwise, or the way a flag picks. --proxy alone runs it
                                        as a proxy, or, while it runs as the Split VPN or a VPN,
                                        serves its proxy beside it over the same connection
  splitwire disconnect <name> [--proxy] | --all
                                        Disconnect a tunnel the service runs, or every one;
                                        --proxy stops only the proxy a Split VPN or VPN serves
  splitwire proxy <tunnel>              Run a tunnel as a local proxy in this console until Ctrl+C
  splitwire warp [name]                 Register a free Cloudflare WARP device as a new tunnel
  splitwire qr <image>|--clipboard|--screen [name]
                                        Import a tunnel from a QR code in an image file, on the
                                        clipboard, such as a Win+Shift+S snip, or on the screen
  splitwire check <tunnel>              Validate a configuration and show its effect
  splitwire apps [filter]               List running programs with their paths
  splitwire direct [add|remove <entry>...]
                                        List, add or remove Always direct address ranges,
                                        addresses and host names, which no tunnel carries
  splitwire settings [<name> on|off]... List the settings for every tunnel, or turn killswitch,
                                        allowlan or strictdns on or off
  splitwire status [name]               Show tunnels, the driver and peer statistics
  splitwire update                      Install the newest signed release over the installed copy
  splitwire manager install [options]   Set up the service the notification area app uses:
                                        --boot or --no-boot turns reconnecting tunnels at boot on
                                        or off, --wireguard-driver and
                                        --split-tunnel-driver install those drivers now, --import
                                        imports from the WireGuard app, --user=SID allows that
                                        user instead of the current one; "manager leave" removes
                                        a user again, "manager uninstall" removes the service
  splitwire cleanup [options]           Uninstall everything but your tunnel files and the
                                        settings; --configs also deletes your tunnel files,
                                        --settings the settings, and --keep-wireguardnt keeps
                                        the WireGuardNT driver
  splitwire version

A <tunnel> is a name, for %APPDATA%\splitwire\<name>.conf, or a path to a .conf file.
Commands that change the system ask for administrator rights, and fail from a console
without a window, where no one sees the prompt. connect, disconnect, direct, settings
and status go through the SplitWire service and need none.
`

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		switch console.Current() {
		case console.None:
			args = []string{tray.Command}
		case console.Own:
			console.Free()
			args = []string{tray.Command}
		}
	}
	if len(args) > 0 && args[0] == tray.Command {
		tray.Version = version
		runTray(args[1:])
		return
	}
	hold, holdOnError := false, false
	if len(args) > 0 && args[0] == elevate.HoldFlag {
		hold = true
		args = args[1:]
	} else if len(args) > 0 && args[0] == elevate.HoldOnErrorFlag {
		holdOnError = true
		args = args[1:]
	}
	if hold || holdOnError {
		console.Ensure()
	}
	err := run(args)
	if err != nil {
		log.Printf("Error: %v", err)
	}
	if hold || (holdOnError && err != nil) {
		elevate.WaitForEnter()
	}
	if err != nil {
		os.Exit(1)
	}
}

// runTray runs the notification area app, detached from any shell so the
// shell gets its prompt back.
func runTray(args []string) {
	if console.Current() == console.Shared {
		self, err := os.Executable()
		if err == nil {
			cmd := exec.Command(self, append([]string{tray.Command}, args...)...)
			cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS}
			err = cmd.Start()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		return
	}
	console.Free()
	if err := tray.Run(args); err != nil {
		text, _ := windows.UTF16PtrFromString("SplitWire could not start:\n\n" + err.Error())
		caption, _ := windows.UTF16PtrFromString("SplitWire")
		windows.MessageBox(0, text, caption, windows.MB_OK|windows.MB_ICONERROR)
		os.Exit(1)
	}
}

// Flags of manager install and cleanup.
var (
	installFlags = []string{"--boot", "--no-boot", "--wireguard-driver", "--split-tunnel-driver", "--import", "--user="}
	cleanupFlags = []string{"--configs", "--settings", "--keep-wireguardnt"}
)

// onlyFlags reports whether every argument is one of allowed. An allowed
// flag ending in = takes a value after it.
func onlyFlags(args []string, allowed ...string) bool {
	for _, a := range args {
		known := false
		for _, f := range allowed {
			if a == f || (strings.HasSuffix(f, "=") && strings.HasPrefix(a, f)) {
				known = true
			}
		}
		if !known {
			return false
		}
	}
	return true
}

// flagValue is the value of the flag prefix, such as --user=, or "".
func flagValue(args []string, prefix string) string {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, prefix); ok {
			return v
		}
	}
	return ""
}

// choice reads a pair of opposite flags.
func choice(args []string, on, off string) manager.Choice {
	switch {
	case hasFlag(args, on):
		return manager.On
	case hasFlag(args, off):
		return manager.Off
	}
	return manager.Keep
}

func hasFlag(args []string, flag string) bool {
	for _, a := range args {
		if a == flag {
			return true
		}
	}
	return false
}

func needArg(args []string, what string) (string, error) {
	if len(args) != 2 {
		return "", fmt.Errorf("usage: splitwire %s %s", args[0], what)
	}
	return args[1], nil
}

// requireAdmin relaunches the command elevated when needed. It reports true
// when the caller should stop because an elevated copy took over. From a
// console without a window, where no one watches for the prompt, it fails.
func requireAdmin(args []string) (bool, error) {
	if elevate.IsElevated() {
		return false, nil
	}
	if console.Hidden() {
		return false, fmt.Errorf("splitwire %s needs administrator rights; run it from an administrator console", args[0])
	}
	log.Printf("Requesting administrator rights; the command continues in a new window")
	return true, elevate.Relaunch(args, true)
}

// existingConf resolves a tunnel argument to a configuration file that exists.
func existingConf(arg string) (string, error) {
	path, err := userconf.Resolve(arg)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) && !userconf.IsPath(arg) {
			return "", fmt.Errorf("no configuration %s; run `splitwire import %s` to copy it from the WireGuard app", path, arg)
		}
		return "", err
	}
	return path, nil
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	if args[0] == manager.RunCommand {
		return manager.Run()
	}
	if args[0] == wgimport.HelperCommand {
		if len(args) < 3 {
			return errors.New("helper needs an output folder and tunnel names")
		}
		return wgimport.RunHelper(args[1], args[2:])
	}
	if _, err := logx.Setup(""); err != nil {
		return err
	}

	switch args[0] {
	case "version", "-v", "--version":
		fmt.Println("splitwire", version)
		return nil
	case "help", "-h", "--help", "/?":
		fmt.Print(usage)
		return nil
	case "check":
		arg, err := needArg(args, "<tunnel>")
		if err != nil {
			return err
		}
		path, err := existingConf(arg)
		if err != nil {
			return err
		}
		return check(path)
	case "warp":
		if len(args) > 2 {
			return errors.New("usage: splitwire warp [name]")
		}
		name := "WARP"
		if len(args) == 2 {
			name = args[1]
		}
		return createWARP(name)
	case "qr":
		if len(args) < 2 || len(args) > 3 {
			return errors.New("usage: splitwire qr <image>|--clipboard|--screen [name]")
		}
		name := "QR"
		if len(args) == 3 {
			name = args[2]
		}
		return importQR(args[1], name)
	case "proxy":
		arg, err := needArg(args, "<tunnel>")
		if err != nil {
			return err
		}
		path, err := existingConf(arg)
		if err != nil {
			return err
		}
		return runProxy(path)
	case "apps":
		filter := ""
		if len(args) > 1 {
			filter = strings.Join(args[1:], " ")
		}
		return apps(filter)
	case "direct":
		return direct(args[1:])
	case "settings":
		return settingsCmd(args[1:])
	case "connect":
		return connect(args[1:])
	case "disconnect":
		return disconnect(args[1:])
	case "status":
		name := ""
		if len(args) > 1 {
			name = args[1]
		}
		return status(name)
	}

	switch args[0] {
	case "import":
	case "manager":
		ok := len(args) >= 2
		if ok {
			switch args[1] {
			case "install":
				ok = onlyFlags(args[2:], installFlags...)
			case "leave":
				ok = onlyFlags(args[2:], "--user=")
			case "uninstall":
				ok = len(args) == 2
			default:
				ok = false
			}
		}
		if !ok {
			flags := strings.ReplaceAll(strings.Join(installFlags, "] ["), "--user=", "--user=SID")
			return errors.New("usage: splitwire manager install [" + flags + "] | leave [--user=SID] | uninstall")
		}
	case "cleanup":
		if !onlyFlags(args[1:], cleanupFlags...) {
			return errors.New("usage: splitwire cleanup [" + strings.Join(cleanupFlags, "] [") + "]")
		}
	case "update":
		if !onlyFlags(args[1:], "--user=") {
			return errors.New("usage: splitwire update [--user=SID]")
		}
		// The user is recorded before elevating, which can switch accounts.
		if flagValue(args[1:], "--user=") == "" {
			sid, err := manager.CurrentUser()
			if err != nil {
				return err
			}
			args = append(args, "--user="+sid)
		}
	default:
		return fmt.Errorf("unknown command %q; run splitwire help", args[0])
	}
	if relaunched, err := requireAdmin(args); relaunched || err != nil {
		return err
	}

	switch args[0] {
	case "import":
		return importTunnels(args[1:])
	case "manager":
		if args[1] == "install" {
			flags := args[2:]
			err := manager.Install(manager.Options{
				Boot: choice(flags, "--boot", "--no-boot"),
				User: flagValue(flags, "--user="),
			})
			if err != nil {
				return err
			}
			// The drivers install on demand and tunnels import later, so
			// failures here leave the install standing.
			ctx := context.Background()
			if hasFlag(flags, "--wireguard-driver") {
				if err := bootstrap.EnsureWireGuardNT(ctx); err != nil {
					log.Printf("Warning: %v; it installs when a VPN tunnel first connects", err)
				}
			}
			if hasFlag(flags, "--split-tunnel-driver") {
				if err := ensureSplitDriver(ctx); err != nil {
					log.Printf("Warning: split tunnel driver: %v; it installs when an include or exclude tunnel first connects", err)
				}
			}
			if hasFlag(flags, "--import") {
				if err := importTunnels(nil); err != nil {
					log.Printf("Warning: import: %v", err)
				}
			}
			return nil
		}
		if args[1] == "leave" {
			user := flagValue(args[2:], "--user=")
			if user == "" {
				var err error
				if user, err = manager.CurrentUser(); err != nil {
					return err
				}
			}
			return manager.Leave(user)
		}
		return manager.Uninstall()
	case "update":
		return selfUpdate(args)
	case "cleanup":
		return cleanup(hasFlag(args[1:], "--configs"), !hasFlag(args[1:], "--settings"), !hasFlag(args[1:], "--keep-wireguardnt"))
	}
	return nil
}

func importTunnels(args []string) error {
	force := false
	var names []string
	for _, a := range args {
		switch {
		case a == "--force" || a == "-f":
			force = true
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown option %s", a)
		default:
			names = append(names, a)
		}
	}
	res, err := wgimport.Import(names, force)
	dir, _ := userconf.Dir()
	for _, n := range res.Imported {
		log.Printf("Imported %s to %s", n, filepath.Join(dir, n+".conf"))
	}
	for _, n := range res.Skipped {
		log.Printf("Skipped %s: %s already exists (--force overwrites it)", n, filepath.Join(dir, n+".conf"))
	}
	if err != nil {
		return err
	}
	if len(res.Imported) > 0 {
		log.Printf("Each imported file ends with a commented [SplitWire] section to edit")
	}
	return nil
}

// createWARP registers a Cloudflare WARP device and saves it as a tunnel
// named name, or name-2 and so on when that is taken.
func createWARP(name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d, err := warp.Register(ctx)
	if err != nil {
		return err
	}
	saved, err := userconf.CreateNew(name, d.Config())
	if err != nil {
		warp.Delete(ctx, d.ID, d.Token)
		return err
	}
	dir, _ := userconf.Dir()
	log.Printf("Created %s (Cloudflare WARP, %s account) in %s", saved, d.AccountType, dir)
	return nil
}

// importQR saves the tunnel in the QR code of an image file, the clipboard
// or the screen.
func importQR(from, name string) error {
	var img image.Image
	var err error
	switch from {
	case "--clipboard":
		img, err = qr.Clipboard()
	case "--screen":
		img, err = qr.Screen()
	default:
		img, err = qr.File(from)
	}
	if err != nil {
		return err
	}
	text, err := qr.Decode(img)
	if err != nil {
		return err
	}
	saved, err := userconf.ImportText(name, text)
	if err != nil {
		return fmt.Errorf("the QR code holds no WireGuard tunnel: %w", err)
	}
	dir, _ := userconf.Dir()
	log.Printf("Created %s in %s", saved, dir)
	return nil
}

func runProxy(path string) error {
	if _, err := userconf.EnsureProxy(path); err != nil {
		return err
	}
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	warnScripts(c)
	// Only administrators can read the settings.
	set, err := settings.Load()
	p, err := proxy.Start(c, err == nil && set.OwnEngine)
	if err != nil {
		return err
	}
	log.Printf("Tunnel %s is up as a proxy: socks5://%s and http://%s; press Ctrl+C to stop", c.WG.Name, c.Proxy, c.Proxy)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	<-ctx.Done()
	log.Printf("Shutting down proxy %s", c.WG.Name)
	p.Close()
	return nil
}

// warnScripts notes the script settings of c, which SplitWire never runs.
func warnScripts(c *config.Config) {
	if scripts := c.Scripts(); len(scripts) > 0 {
		log.Printf("Warning: %s sets %s, which SplitWire never runs", c.WG.Name, strings.Join(scripts, ", "))
	}
}

func check(path string) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	warnScripts(c)
	fmt.Printf("Tunnel      %s\n", c.WG.Name)
	fmt.Printf("Mode        %s\n", c.Mode)
	for _, p := range c.WG.Peers {
		ep := "(none)"
		if !p.Endpoint.IsEmpty() {
			ep = p.Endpoint.String()
		}
		fmt.Printf("Peer        %s at %s\n", p.PublicKey.String(), ep)
	}
	if len(c.WG.Interface.DNS) > 0 {
		fmt.Printf("DNS         %v for the whole system\n", c.WG.Interface.DNS)
	} else {
		fmt.Printf("DNS         system settings\n")
	}
	if c.WG.Interface.TableOff {
		fmt.Printf("Routes      none (Table = off)\n")
	} else {
		for _, f := range []struct {
			family winipcfg.AddressFamily
			label  string
		}{{windows.AF_INET, "IPv4"}, {windows.AF_INET6, "IPv6"}} {
			routes, warnings := netcfg.Routes(c, f.family)
			for _, r := range routes {
				fmt.Printf("Route       %-20s metric %d\n", r.Destination, r.Metric)
			}
			for _, w := range warnings {
				fmt.Printf("Warning     %s\n", w)
			}
		}
	}
	if c.Proxy.IsValid() {
		fmt.Printf("Proxy       %s when run as a proxy\n", c.Proxy)
	} else {
		fmt.Printf("Proxy       a free port from %d up, assigned when first run as a proxy\n", userconf.FirstProxyPort)
	}
	if c.Mode != config.ModeFull {
		paths, warnings, err := c.ExpandApps()
		if err != nil {
			return err
		}
		for _, w := range warnings {
			fmt.Printf("Warning     %s\n", w)
		}
		for _, p := range paths {
			note := ""
			if _, err := os.Stat(p); err != nil {
				note = " (not found yet)"
			}
			fmt.Printf("App         %s%s\n", p, note)
		}
		switch c.Mode {
		case config.ModeInclude:
			fmt.Println("\nListed apps and their child processes use only the tunnel; they cannot reach the local network.")
			if !c.HasDefaultRoute() {
				fmt.Println("AllowedIPs has no default route, so listed apps reach only the AllowedIPs ranges.")
			}
		case config.ModeExclude:
			fmt.Println("\nListed apps and their child processes bypass the tunnel.")
		}
	}
	return nil
}

// describe says how a manager tunnel runs.
func describe(t ipc.Tunnel) string {
	var s string
	switch t.As {
	case ipc.AsProxy:
		return "proxy on " + t.Listen
	case ipc.AsSplit:
		s = fmt.Sprintf("Split VPN, mode %s, %d apps", t.Mode, t.Apps)
	default:
		s = "VPN"
	}
	if t.Listen != "" {
		s += ", proxy on " + t.Listen
	}
	return s
}

func apps(filter string) error {
	procs, err := stdriver.Processes()
	if err != nil {
		return err
	}
	seen := make(map[string]bool)
	var paths []string
	for _, p := range procs {
		if p.DOSPath == "" || seen[strings.ToLower(p.DOSPath)] {
			continue
		}
		if filter != "" && !strings.Contains(strings.ToLower(p.DOSPath), strings.ToLower(filter)) {
			continue
		}
		seen[strings.ToLower(p.DOSPath)] = true
		paths = append(paths, p.DOSPath)
	}
	sort.Slice(paths, func(i, j int) bool { return strings.ToLower(paths[i]) < strings.ToLower(paths[j]) })
	for _, p := range paths {
		fmt.Println(p)
	}
	if !elevate.IsElevated() {
		fmt.Fprintln(os.Stderr, "\nPrograms running as other users or elevated are hidden; run from an administrator console to list them.")
	}
	return nil
}

// status shows the tunnel files, what the SplitWire service runs, the
// installed tunnel services and the split tunnel driver. Adapter details of
// tunnels outside the service need an administrator console.
func status(name string) error {
	elevated := elevate.IsElevated()
	if dir, err := userconf.Dir(); err == nil {
		names, err := userconf.Names()
		if err != nil {
			return err
		}
		if len(names) == 0 {
			fmt.Printf("No tunnels in %s; `splitwire import` copies them from the WireGuard app.\n", dir)
		} else {
			fmt.Printf("Tunnels in %s: %s\n", dir, strings.Join(names, ", "))
		}
	}
	var st *ipc.Status
	if manager.Installed() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		rep, err := ipc.Call(ctx, ipc.Request{Op: ipc.OpStatus})
		cancel()
		if err != nil {
			fmt.Printf("Manager: %v\n", err)
		} else {
			st = rep.Status
			boot := ""
			if st.Boot {
				boot = "; running tunnels come back when Windows starts"
			}
			fmt.Printf("Manager: %d tunnels%s\n", len(st.Tunnels), boot)
			for _, t := range st.Tunnels {
				printTunnel(t)
			}
			set := st.Settings
			on := map[bool]string{true: "on", false: "off"}
			fmt.Printf("Protection: kill switch %s, local network allowed %s, only the tunnels' DNS servers %s\n",
				on[set.KillSwitch], on[set.AllowLAN], on[set.StrictDNS])
			if len(set.Direct) > 0 {
				fmt.Printf("Always direct: %s\n", strings.Join(set.Direct, ", "))
			}
		}
	} else {
		fmt.Println("Manager: not installed (splitwire manager install)")
	}
	if name != "" {
		found := st != nil && st.Find(name) != nil
		if elevated {
			adapter, err := engine.PrintAdapterStatus(os.Stdout, name)
			if err != nil {
				return err
			}
			found = found || adapter
		}
		switch {
		case found:
		case elevated:
			fmt.Printf("No running tunnel named %s.\n", name)
		default:
			fmt.Printf("The SplitWire service runs no tunnel named %s; an administrator console also finds tunnels started with splitwire up.\n", name)
		}
	}

	switch {
	case st != nil && st.Driver != "":
		fmt.Printf("Split tunnel driver: %s\n", st.Driver)
	case elevated:
		fmt.Printf("Split tunnel driver: %s\n", stdriver.Describe())
	default:
		fmt.Println("Split tunnel driver: an administrator console shows it")
	}
	return nil
}

// printTunnel prints a tunnel the SplitWire service runs, with its peers.
func printTunnel(t ipc.Tunnel) {
	fmt.Printf("  %s: %s, %s", t.Name, describe(t), t.State)
	if t.Error != "" {
		fmt.Printf(": %s", t.Error)
	}
	fmt.Println()
	for _, p := range t.Peers {
		at := ""
		if p.Endpoint != "" {
			at = " at " + p.Endpoint
		}
		fmt.Printf("    peer %s%s: handshake %s, received %s, sent %s\n", p.PublicKey, at, stats.Ago(p.LastHandshake), stats.Bytes(p.RxBytes), stats.Bytes(p.TxBytes))
	}
}

// connect brings a tunnel up in the SplitWire service, as the app's menu
// does: as the Split VPN when its Mode picks apps and as a VPN otherwise,
// or as the flags say. --proxy alone runs it as a proxy, unless it already
// runs as the Split VPN or a VPN, which then serves its proxy beside it;
// with --split or --vpn it connects that way and serves the proxy too. A
// tunnel without a Proxy address gets one written to its file first.
func connect(args []string) error {
	const usage = "usage: splitwire connect <tunnel> [--split|--vpn] [--proxy]"
	arg, as, withProxy := "", "", false
	for _, a := range args {
		way := map[string]string{"--split": ipc.AsSplit, "--vpn": ipc.AsVPN}[a]
		switch {
		case way != "" && as == "":
			as = way
		case a == "--proxy" && !withProxy:
			withProxy = true
		case !strings.HasPrefix(a, "-") && arg == "":
			arg = a
		default:
			return errors.New(usage)
		}
	}
	if arg == "" {
		return errors.New(usage)
	}
	if !manager.Installed() {
		return errors.New("the SplitWire service is not installed (splitwire manager install)")
	}
	path, err := existingConf(arg)
	if err != nil {
		return err
	}
	if withProxy {
		if _, err := userconf.EnsureProxy(path); err != nil {
			return err
		}
	}
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	warnScripts(c)
	text, err := c.WithExpandedApps()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := ipc.Dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	rep, err := conn.Call(ipc.Request{Op: ipc.OpStatus})
	if err != nil {
		return err
	}
	now := rep.Status.Find(c.WG.Name)
	if withProxy && as == "" {
		if now.Running() && ipc.Adapter(now.As) {
			as = now.As
		} else {
			as = ipc.AsProxy
		}
	}
	if as == "" {
		as = ipc.AsVPN
		if c.Mode != config.ModeFull {
			as = ipc.AsSplit
		}
	}
	// Adding the proxy to a tunnel already connected this way leaves the
	// connection alone.
	beside := withProxy && ipc.Adapter(as)
	if !beside || !now.Running() || now.As != as || now.ConfigHash != ipc.ConfigHash(text) {
		if rep, err = conn.Call(ipc.Request{Op: ipc.OpUp, Name: c.WG.Name, As: as, Config: text}); err != nil {
			return err
		}
	}
	if beside {
		if rep, err = conn.Call(ipc.Request{Op: ipc.OpProxy, Name: c.WG.Name, Listen: c.Proxy.String()}); err != nil {
			return err
		}
	}
	if t := rep.Status.Find(c.WG.Name); t != nil {
		printTunnel(*t)
	}
	return nil
}

// disconnect takes down a tunnel the SplitWire service runs, or every one.
func disconnect(args []string) error {
	const usage = "usage: splitwire disconnect <name> [--proxy] | --all"
	proxyOnly := len(args) == 2 && args[1] == "--proxy"
	if proxyOnly {
		args = args[:1]
	}
	if len(args) != 1 || (strings.HasPrefix(args[0], "-") && (args[0] != "--all" || proxyOnly)) {
		return errors.New(usage)
	}
	if !manager.Installed() {
		return errors.New("the SplitWire service is not installed (splitwire manager install)")
	}
	name := args[0]
	if name == "--all" {
		name = ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := ipc.Dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if name != "" {
		rep, err := conn.Call(ipc.Request{Op: ipc.OpStatus})
		if err != nil {
			return err
		}
		t := rep.Status.Find(name)
		if t == nil {
			return fmt.Errorf("the SplitWire service runs no tunnel named %s", name)
		}
		if proxyOnly {
			if t.As == ipc.AsProxy || t.Listen == "" {
				return fmt.Errorf("%s serves no proxy beside a Split VPN or VPN", name)
			}
			if _, err := conn.Call(ipc.Request{Op: ipc.OpProxy, Name: name}); err != nil {
				return err
			}
			fmt.Printf("Stopped %s's proxy; %s stays connected\n", name, name)
			return nil
		}
	}
	if _, err := conn.Call(ipc.Request{Op: ipc.OpDown, Name: name}); err != nil {
		return err
	}
	if name == "" {
		fmt.Println("Disconnected every tunnel")
	} else {
		fmt.Printf("Disconnected %s\n", name)
	}
	return nil
}

// selfUpdate installs the newest signed release over the installed copy,
// then runs the new executable's manager install, which restarts the
// manager service with it. The installed copy does the work, so the version
// it compares against is the installed one.
func selfUpdate(args []string) error {
	if !manager.Installed() {
		return errors.New("SplitWire is not installed; `splitwire manager install` installs this copy")
	}
	installed, err := bootstrap.ExePath()
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Clean(self), filepath.Clean(installed)) {
		return runInstalled(installed, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	m, err := update.Latest(ctx)
	if errors.Is(err, update.ErrNoRelease) {
		log.Printf("SplitWire %s is installed; %v", version, err)
		return nil
	}
	if err != nil {
		return err
	}
	if !update.Newer(m.Version, version) {
		log.Printf("SplitWire %s is the newest version", version)
		return nil
	}
	log.Printf("Downloading SplitWire %s", m.Version)
	exe, err := m.Download(ctx)
	if err != nil {
		return err
	}
	if err := bootstrap.ReplaceExe(exe); err != nil {
		return err
	}
	log.Printf("Installed SplitWire %s; restarting the manager service with it", m.Version)
	return runInstalled(installed, "manager", "install", "--wireguard-driver", "--split-tunnel-driver",
		"--user="+flagValue(args[1:], "--user="))
}

// runInstalled runs the installed executable with args in this console.
func runInstalled(exe string, args ...string) error {
	cmd := exec.Command(exe, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", exe, strings.Join(args, " "), err)
	}
	return nil
}

// direct lists the Always direct entries, or adds or removes some through
// the manager.
func direct(args []string) error {
	const usage = "usage: splitwire direct [add|remove <range, address or host name>...]"
	if !manager.Installed() {
		return errors.New("the SplitWire service is not installed (splitwire manager install)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rep, err := ipc.Call(ctx, ipc.Request{Op: ipc.OpStatus})
	if err != nil {
		return err
	}
	s := rep.Status.Settings
	if len(args) == 0 {
		if len(s.Direct) == 0 {
			fmt.Println("Always direct: nothing")
		}
		for _, e := range s.Direct {
			fmt.Println(e)
		}
		return nil
	}
	if len(args) < 2 {
		return errors.New(usage)
	}
	entries := args[1:]
	if _, err := config.ParseDirect(entries); err != nil {
		return err
	}
	switch args[0] {
	case "add":
		for _, e := range entries {
			if !slices.Contains(s.Direct, e) {
				s.Direct = append(s.Direct, e)
			}
		}
	case "remove":
		for _, e := range entries {
			i := slices.Index(s.Direct, e)
			if i < 0 {
				return fmt.Errorf("%s is not in the Always direct list", e)
			}
			s.Direct = slices.Delete(s.Direct, i, i+1)
		}
	default:
		return errors.New(usage)
	}
	if _, err := ipc.Call(ctx, ipc.Request{Op: ipc.OpSettings, Settings: &s}); err != nil {
		return err
	}
	fmt.Printf("Always direct: %s\n", strings.Join(s.Direct, ", "))
	return nil
}

// ensureSplitDriver installs the split tunnel driver and starts its service.
func ensureSplitDriver(ctx context.Context) error {
	if err := bootstrap.EnsureDirs(); err != nil {
		return err
	}
	sys, err := bootstrap.EnsureDriver(ctx)
	if err != nil {
		return err
	}
	return bootstrap.EnsureDriverService(sys)
}

// cleanup removes everything splitwire installed: its service, the split
// tunnel driver, firewall objects, Program Files\splitwire, the sign-in
// entry and temporary files. The machine-wide settings stay for a later
// install unless keepSettings is false. With wireguardNT, the WireGuardNT
// driver goes too unless the WireGuard app, which shares it, is installed.
// With configs, the tunnel configurations in %APPDATA%\splitwire go as
// well.
func cleanup(configs, keepSettings, wireguardNT bool) error {
	if err := manager.Uninstall(); err != nil {
		return err
	}
	if err := wgimport.RemoveHelperService(); err != nil {
		log.Printf("Warning: %v", err)
	}
	drv, err := stdriver.Open()
	switch {
	case errors.Is(err, stdriver.ErrInUse):
		return errors.New("a tunnel is using the split tunnel driver; stop it first")
	case err == nil:
		if err := drv.Reset(); err != nil {
			log.Printf("Warning: %v", err)
		}
		drv.Close()
	}
	if err := bootstrap.RemoveDriverService(); err != nil {
		return err
	}
	if err := firewall.RemoveSublayers(); err != nil {
		log.Printf("Warning: remove firewall sublayers: %v", err)
	}
	if wireguardNT {
		removeWireGuardNT()
	}

	root, err := bootstrap.Root()
	if err != nil {
		return err
	}
	keep := ""
	if keepSettings {
		if p, err := settings.Path(); err == nil {
			if _, err := os.Stat(p); err == nil {
				keep = p
			}
		}
	}
	pending, err := bootstrap.RemoveRoot(keep)
	if err != nil {
		return err
	}
	if pending > 0 {
		log.Printf("Removed %s except %d files and folders in use, which go at the next restart", root, pending)
	} else {
		log.Printf("Removed %s", root)
	}
	if keep != "" {
		log.Printf("Kept the settings in %s", keep)
	}

	if lnk, err := shortcut.StartMenu(tray.StartMenuName); err == nil && os.Remove(lnk) == nil {
		log.Printf("Removed the Start menu shortcut %s", lnk)
	}
	if err := tray.RemoveRunAtLogin(); err != nil {
		log.Printf("Warning: remove the sign-in entry: %v", err)
	}
	tray.RemoveTempFiles()
	if n := netcfg.ClearAllScopedDNS(); n > 0 {
		log.Printf("Removed %d DNS policy rules", n)
	}
	if configs {
		dir, err := userconf.Dir()
		if err != nil {
			return err
		}
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("remove %s: %w", dir, err)
		}
		log.Printf("Removed %s", dir)
	} else if dir, err := userconf.Dir(); err == nil {
		log.Printf("Kept the tunnel configurations in %s", dir)
	}
	return nil
}

// removeWireGuardNT deletes the WireGuardNT driver when the WireGuard app
// is not installed. The driver refuses while any WireGuard adapter exists.
func removeWireGuardNT() {
	if wgimport.AppInstalled() {
		log.Printf("The WireGuardNT driver stays installed; the WireGuard app uses it")
		return
	}
	dll, err := bootstrap.DLLPath()
	if err != nil {
		return
	}
	if _, err := os.Stat(dll); err != nil {
		return
	}
	if err := bootstrap.LoadWireGuardDLL(dll); err != nil {
		log.Printf("Warning: %v", err)
		return
	}
	if err := driver.Uninstall(); err != nil {
		log.Printf("Warning: remove the WireGuardNT driver: %v", err)
		return
	}
	log.Printf("Removed the WireGuardNT driver")
}

// switches are the machine-wide settings that turn on and off, by the
// names "splitwire settings" takes.
var switches = []struct {
	name, label string
	field       func(*settings.Settings) *bool
}{
	{"killswitch", "Kill switch", func(s *settings.Settings) *bool { return &s.KillSwitch }},
	{"allowlan", "Allow the local network", func(s *settings.Settings) *bool { return &s.AllowLAN }},
	{"strictdns", "Use only the tunnels' DNS servers", func(s *settings.Settings) *bool { return &s.StrictDNS }},
	{"engine", "Run tunnels on SplitWire's engine", func(s *settings.Settings) *bool { return &s.OwnEngine }},
}

// settingsCmd lists the machine-wide settings, or changes them through the
// service from pairs of a name and on or off.
func settingsCmd(args []string) error {
	const usage = "usage: splitwire settings [killswitch|allowlan|strictdns|engine on|off]..."
	if len(args)%2 != 0 {
		return errors.New(usage)
	}
	if !manager.Installed() {
		return errors.New("the SplitWire service is not installed (splitwire manager install)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rep, err := ipc.Call(ctx, ipc.Request{Op: ipc.OpStatus})
	if err != nil {
		return err
	}
	s := rep.Status.Settings
	for i := 0; i < len(args); i += 2 {
		on, ok := map[string]bool{"on": true, "off": false}[strings.ToLower(args[i+1])]
		found := false
		for _, sw := range switches {
			if strings.EqualFold(args[i], sw.name) {
				*sw.field(&s), found = on, true
			}
		}
		if !ok || !found {
			return errors.New(usage)
		}
	}
	if len(args) > 0 {
		if _, err := ipc.Call(ctx, ipc.Request{Op: ipc.OpSettings, Settings: &s}); err != nil {
			return err
		}
	}
	state := map[bool]string{true: "on", false: "off"}
	for _, sw := range switches {
		note := ""
		if sw.name == "allowlan" && !s.KillSwitch {
			note = "; applies while the kill switch is on"
		}
		if sw.name == "engine" {
			note = "; applies when a tunnel connects"
		}
		fmt.Printf("%-34s %-3s  (%s%s)\n", sw.label, state[*sw.field(&s)], sw.name, note)
	}
	direct := "nothing"
	if len(s.Direct) > 0 {
		direct = strings.Join(s.Direct, ", ")
	}
	fmt.Printf("%-34s %s  (splitwire direct)\n", "Always direct", direct)
	return nil
}
