package link

import (
	"errors"
	"fmt"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"
)

// TUN is a network adapter of Linux.
type TUN struct {
	f     *os.File
	mtu   int
	Name  string
	buf   []byte
	batch [][]byte
	raw   func(func(uintptr) bool) error
}

// NewTUN creates an adapter with the IPv4 address and the range that prefix
// gives.
func NewTUN(name string, prefix netip.Prefix, mtu int) (*TUN, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("/dev/net/tun: %w", err)
	}
	req, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF: %w", err)
	}
	t := &TUN{f: os.NewFile(uintptr(fd), "tun"), mtu: mtu, Name: req.Name(), buf: make([]byte, 64*mtu)}
	rc, err := t.f.SyscallConn()
	if err == nil {
		t.raw = rc.Read
		err = t.configure(prefix)
	}
	if err != nil {
		t.f.Close()
		return nil, err
	}
	return t, nil
}

// FromFD takes over a TUN that the system made, as Android does.
func FromFD(fd int, mtu int) (*TUN, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	t := &TUN{f: os.NewFile(uintptr(fd), "tun"), mtu: mtu, buf: make([]byte, 64*mtu)}
	rc, err := t.f.SyscallConn()
	if err != nil {
		t.f.Close()
		return nil, err
	}
	t.raw = rc.Read
	return t, nil
}

func (t *TUN) configure(prefix netip.Prefix) error {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	set := func(op uint, fill func(*unix.Ifreq) error) error {
		req, err := unix.NewIfreq(t.Name)
		if err != nil {
			return err
		}
		return errors.Join(fill(req), unix.IoctlIfreq(s, op, req))
	}
	mask := ^uint32(0) << (32 - prefix.Bits())
	return errors.Join(
		set(unix.SIOCSIFADDR, func(r *unix.Ifreq) error { return r.SetInet4Addr(prefix.Addr().AsSlice()) }),
		set(unix.SIOCSIFNETMASK, func(r *unix.Ifreq) error {
			return r.SetInet4Addr([]byte{byte(mask >> 24), byte(mask >> 16), byte(mask >> 8), byte(mask)})
		}),
		set(unix.SIOCSIFMTU, func(r *unix.Ifreq) error { r.SetUint32(uint32(t.mtu)); return nil }),
		set(unix.SIOCSIFFLAGS, func(r *unix.Ifreq) error { r.SetUint16(unix.IFF_UP | unix.IFF_RUNNING); return nil }),
	)
}

// Read implements Device.
func (t *TUN) Read(f func([][]byte)) error {
	t.batch = t.batch[:0]
	var failed error
	err := t.raw(func(fd uintptr) bool {
		at := 0
		for len(t.batch) < 64 {
			n, err := unix.Read(int(fd), t.buf[at:at+t.mtu])
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN {
				return len(t.batch) > 0
			}
			if err != nil {
				failed = err
				return true
			}
			t.batch = append(t.batch, t.buf[at:at+n:at+n])
			at += t.mtu
		}
		return true
	})
	if err = errors.Join(err, failed); err != nil {
		return err
	}
	f(t.batch)
	return nil
}

// Write implements Device.
func (t *TUN) Write(b []byte) error {
	_, err := t.f.Write(b)
	return err
}

// MTU implements Device.
func (t *TUN) MTU() int { return t.mtu }

// Close implements Device.
func (t *TUN) Close() error { return t.f.Close() }
