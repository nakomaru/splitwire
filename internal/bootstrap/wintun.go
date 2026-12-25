package bootstrap

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"runtime"

	"splitwire/internal/fetch"
)

// Wintun 0.14.1, the adapter driver of SplitWire's own engine. The zip's
// hash covers every DLL inside it.
const (
	wintunURL    = "https://www.wintun.net/builds/wintun-0.14.1.zip"
	wintunSHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
	wintunLimit  = 4 << 20
	wintunDLL    = "wintun.dll"
	wintunZip    = "wintun-0.14.1.zip"
)

// EnsureWintun installs wintun.dll and returns its path.
func EnsureWintun(ctx context.Context) (string, error) {
	dir, err := BinDir()
	if err != nil {
		return "", err
	}
	return WintunIn(ctx, dir)
}

// WintunIn puts wintun.dll into dir and returns its path. The zip stays next
// to it, so that every start checks the DLL against the pinned release.
func WintunIn(ctx context.Context, dir string) (string, error) {
	zipped := filepath.Join(dir, wintunZip)
	if !fileMatches(zipped, wintunSHA256) {
		log.Printf("Downloading %s", wintunURL)
		b, err := fetch.Bytes(ctx, wintunURL, wintunLimit)
		if err != nil {
			return "", err
		}
		if err := writeVerified(zipped, b, wintunSHA256); err != nil {
			return "", err
		}
	}
	dll, err := wintunFromZip(zipped)
	if err != nil {
		return "", err
	}
	dst := filepath.Join(dir, wintunDLL)
	if fileMatches(dst, sha256Hex(dll)) {
		return dst, nil
	}
	if err := writeVerified(dst, dll, sha256Hex(dll)); err != nil {
		return "", err
	}
	log.Printf("Installed %s", dst)
	return dst, nil
}

func wintunFromZip(path string) ([]byte, error) {
	z, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	member := "wintun/bin/" + runtime.GOARCH + "/" + wintunDLL
	f, err := z.Open(member)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", member, err)
	}
	defer f.Close()
	var b bytes.Buffer
	_, err = io.Copy(&b, io.LimitReader(f, wintunLimit))
	return b.Bytes(), err
}
