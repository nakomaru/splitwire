// Command openwrtpkg builds SplitWire for OpenWrt routers: a package for
// opkg, and an archive with the same files for versions that use apk.
//
//	go run ./tools/openwrtpkg -out <folder> arm64 arm-7 mipsle amd64
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const scripts = "/etc/init.d/ /etc/uci-defaults/ /usr/sbin/"

func main() {
	log.SetFlags(0)
	out := flag.String("out", "", "`folder` for the packages (required)")
	version := flag.String("version", "0.0.0", "version of the packages")
	flag.Parse()
	if *out == "" || flag.NArg() == 0 {
		log.Fatal("usage: openwrtpkg -out FOLDER ARCH...\nARCH is a GOARCH, with -7 for GOARM=7 after arm")
	}
	for _, arch := range flag.Args() {
		if err := build(*out, *version, arch); err != nil {
			log.Fatalf("%s: %v", arch, err)
		}
	}
}

func build(out, version, arch string) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	goarch, arm, _ := strings.Cut(arch, "-")
	bin := filepath.Join(out, "splitwired-"+arch)
	c := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", bin, "./cmd/splitwired")
	// Most routers with MIPS have no floating point unit.
	c.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch, "GOARM="+arm, "GOMIPS=softfloat")
	if arm == "" {
		c.Env = append(c.Env, "GOARM=7")
	}
	c.Stderr = os.Stderr
	if err := c.Run(); err != nil {
		return err
	}
	defer os.Remove(bin)
	program, err := os.ReadFile(bin)
	if err != nil {
		return err
	}
	data := newArchive()
	if err := data.tree("openwrt/files"); err != nil {
		return err
	}
	data.file("./usr/sbin/splitwired", program)
	files := data.done()

	control := newArchive()
	control.file("./control", fmt.Appendf(nil, "Package: splitwire\nVersion: %s\nArchitecture: all\nMaintainer: nakomaru\nSection: net\nPriority: optional\n"+
		"Depends: kmod-tun, ca-bundle, nftables\nDescription: Split tunnels for the devices of a network, over WireGuard, AmneziaWG and VLESS.\n", version))
	control.file("./conffiles", []byte("/etc/config/splitwire\n"))
	control.script("./postinst", "#!/bin/sh\n[ -n \"$IPKG_INSTROOT\" ] || {\n\tsh /etc/uci-defaults/60-splitwire && rm -f /etc/uci-defaults/60-splitwire\n"+
		"\t/etc/init.d/splitwire enable\n\t/etc/init.d/splitwire start\n}\nexit 0\n")
	control.script("./prerm", "#!/bin/sh\n[ -n \"$IPKG_INSTROOT\" ] || { /etc/init.d/splitwire stop; /etc/init.d/splitwire disable; }\nexit 0\n")

	ipk := newArchive()
	ipk.file("./debian-binary", []byte("2.0\n"))
	ipk.file("./data.tar.gz", files)
	ipk.file("./control.tar.gz", control.done())
	base := filepath.Join(out, fmt.Sprintf("splitwire_%s_%s", version, arch))
	if err := os.WriteFile(base+".ipk", ipk.done(), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(base+".tar.gz", files, 0o644); err != nil {
		return err
	}
	fmt.Printf("%s.ipk and .tar.gz\n", base)
	return nil
}

// archive is a compressed tar file in memory whose files belong to root.
type archive struct {
	buf  bytes.Buffer
	gz   *gzip.Writer
	tar  *tar.Writer
	dirs map[string]bool
}

func newArchive() *archive {
	a := &archive{dirs: make(map[string]bool)}
	a.gz, _ = gzip.NewWriterLevel(&a.buf, gzip.BestCompression)
	a.tar = tar.NewWriter(a.gz)
	return a
}

func (a *archive) file(name string, b []byte) {
	mode := int64(0o644)
	for _, dir := range strings.Fields(scripts) {
		if strings.HasPrefix(name, "."+dir) {
			mode = 0o755
		}
	}
	a.write(name, b, mode)
}

func (a *archive) script(name, text string) { a.write(name, []byte(text), 0o755) }

func (a *archive) write(name string, b []byte, mode int64) {
	parts := strings.Split(name, "/")
	for i := 2; i < len(parts); i++ {
		if dir := strings.Join(parts[:i], "/") + "/"; !a.dirs[dir] {
			a.dirs[dir] = true
			a.tar.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: dir, Mode: 0o755, ModTime: time.Unix(0, 0), Uname: "root", Gname: "root"})
		}
	}
	a.tar.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Size: int64(len(b)), Mode: mode, ModTime: time.Unix(0, 0), Uname: "root", Gname: "root"})
	a.tar.Write(b)
}

func (a *archive) tree(root string) error {
	return fs.WalkDir(os.DirFS(root), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		f, err := os.Open(filepath.Join(root, path))
		if err != nil {
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(f)
		if err != nil {
			return err
		}
		// Shells on the router do not read Windows' line endings.
		a.file("./"+path, bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")))
		return nil
	})
}

func (a *archive) done() []byte {
	a.tar.Close()
	a.gz.Close()
	return a.buf.Bytes()
}
