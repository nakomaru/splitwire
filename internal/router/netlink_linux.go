package router

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// netlink talks to the kernel's routing tables.
type netlink struct {
	mu  sync.Mutex
	fd  int
	seq uint32
	buf []byte
}

func newNetlink() (*netlink, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("netlink: %w", err)
	}
	return &netlink{fd: fd, buf: make([]byte, 1<<16)}, nil
}

func (n *netlink) close() { unix.Close(n.fd) }

var native = binary.NativeEndian

// attr appends an attribute.
func attr(b []byte, kind uint16, data []byte) []byte {
	b = native.AppendUint16(b, uint16(4+len(data)))
	b = native.AppendUint16(b, kind)
	b = append(b, data...)
	return append(b, make([]byte, -len(data)&3)...)
}

func attr32(b []byte, kind uint16, v uint32) []byte {
	return attr(b, kind, native.AppendUint32(nil, v))
}

// attrs calls f with each attribute of b.
func attrs(b []byte, f func(kind uint16, data []byte)) {
	for len(b) >= 4 {
		n := int(native.Uint16(b))
		if n < 4 || n > len(b) {
			return
		}
		f(native.Uint16(b[2:])&^(unix.NLA_F_NESTED|unix.NLA_F_NET_BYTEORDER), b[4:n])
		b = b[min((n+3)&^3, len(b)):]
	}
}

// do sends one request and calls each with every message of the answer.
func (n *netlink) do(kind, flags uint16, body []byte, each func(kind uint16, body []byte)) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seq++
	flags |= unix.NLM_F_REQUEST
	if each == nil {
		flags |= unix.NLM_F_ACK
	}
	m := native.AppendUint32(nil, uint32(unix.SizeofNlMsghdr+len(body)))
	m = native.AppendUint16(m, kind)
	m = native.AppendUint16(m, flags)
	m = native.AppendUint32(m, n.seq)
	m = native.AppendUint32(m, 0)
	m = append(m, body...)
	if err := unix.Sendto(n.fd, m, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return os.NewSyscallError("netlink", err)
	}
	for {
		size, _, err := unix.Recvfrom(n.fd, n.buf, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return os.NewSyscallError("netlink", err)
		}
		for b := n.buf[:size]; len(b) >= unix.SizeofNlMsghdr; {
			length := int(native.Uint32(b))
			if length < unix.SizeofNlMsghdr || length > len(b) {
				return errors.New("netlink: a message was cut off")
			}
			got, seq, body := native.Uint16(b[4:]), native.Uint32(b[8:]), b[unix.SizeofNlMsghdr:length]
			b = b[min((length+3)&^3, len(b)):]
			if seq != n.seq {
				continue
			}
			switch got {
			case unix.NLMSG_DONE:
				return nil
			case unix.NLMSG_ERROR:
				if len(body) < 4 {
					return errors.New("netlink: a message was cut off")
				}
				if e := int32(native.Uint32(body)); e != 0 {
					return unix.Errno(-e)
				}
				return nil
			default:
				if each != nil {
					each(got, body)
				}
			}
		}
	}
}

func family(v6 bool) byte {
	if v6 {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

// addAddress gives an adapter an address.
func (n *netlink) addAddress(index int, p netip.Prefix) error {
	a := p.Addr()
	b := []byte{family(a.Is6()), byte(p.Bits()), unix.IFA_F_NODAD, unix.RT_SCOPE_UNIVERSE}
	b = native.AppendUint32(b, uint32(index))
	b = attr(b, unix.IFA_LOCAL, a.AsSlice())
	b = attr(b, unix.IFA_ADDRESS, a.AsSlice())
	return n.do(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, b, nil)
}

// entry is a route of the engine's table: to its adapter, or one of a kind
// that needs none.
type entry struct {
	dst  netip.Prefix
	kind uint8 // unix.RTN_UNICAST, RTN_THROW or RTN_UNREACHABLE
}

// Metrics of the engine's routes. The unreachable ones only count once the
// adapter's are gone.
const (
	metricRoute = 1
	metricBlock = 1 << 30
)

func routeBody(e entry, table uint32, index int) []byte {
	b := []byte{family(e.dst.Addr().Is6()), byte(e.dst.Bits()), 0, 0, unix.RT_TABLE_UNSPEC, unix.RTPROT_STATIC, unix.RT_SCOPE_UNIVERSE, e.kind, 0, 0, 0, 0}
	metric := uint32(metricRoute)
	if e.kind == unix.RTN_UNREACHABLE {
		metric = metricBlock
	}
	b = attr32(b, unix.RTA_TABLE, table)
	b = attr32(b, unix.RTA_PRIORITY, metric)
	if e.dst.Bits() > 0 {
		b = attr(b, unix.RTA_DST, e.dst.Addr().AsSlice())
	}
	if e.kind == unix.RTN_UNICAST {
		b = attr32(b, unix.RTA_OIF, uint32(index))
	}
	return b
}

func (n *netlink) addRoute(e entry, table uint32, index int) error {
	return n.do(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, routeBody(e, table, index), nil)
}

func (n *netlink) delRoute(e entry, table uint32, index int) error {
	err := n.do(unix.RTM_DELROUTE, 0, routeBody(e, table, index), nil)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	return err
}

// flush empties a routing table.
func (n *netlink) flush(table uint32) error {
	for _, v6 := range []bool{false, true} {
		var bodies [][]byte
		err := n.do(unix.RTM_GETROUTE, unix.NLM_F_DUMP, append([]byte{family(v6)}, make([]byte, 11)...), func(_ uint16, b []byte) {
			// A kernel without a family answers for the others.
			if len(b) < 12 || b[0] != family(v6) {
				return
			}
			in := uint32(b[4])
			attrs(b[12:], func(kind uint16, d []byte) {
				if kind == unix.RTA_TABLE && len(d) == 4 {
					in = native.Uint32(d)
				}
			})
			if in == table {
				bodies = append(bodies, append([]byte(nil), b...))
			}
		})
		if err != nil {
			return err
		}
		for _, b := range bodies {
			if err := n.do(unix.RTM_DELROUTE, 0, b, nil); err != nil && !errors.Is(err, unix.ESRCH) {
				return err
			}
		}
	}
	return nil
}

// The rules that lead packets to the engine's table: destinations that the
// main table knows better than by its default route stay there, and so do
// packets that carry the engine's mark.
func ruleBodies(v6 bool, priority, table, mark uint32) [2][]byte {
	head := func(table uint32, flags uint32) []byte {
		b := []byte{family(v6), 0, 0, 0, unix.RT_TABLE_UNSPEC, 0, 0, unix.FR_ACT_TO_TBL}
		b = native.AppendUint32(b, flags)
		return attr32(b, unix.FRA_TABLE, table)
	}
	local := attr32(head(unix.RT_TABLE_MAIN, 0), unix.FRA_PRIORITY, priority)
	local = attr32(local, unix.FRA_SUPPRESS_PREFIXLEN, 0)
	ours := attr32(head(table, unix.FIB_RULE_INVERT), unix.FRA_PRIORITY, priority+1)
	ours = attr32(ours, unix.FRA_FWMARK, mark)
	ours = attr32(ours, unix.FRA_FWMASK, 0xffffffff)
	return [2][]byte{local, ours}
}

func (n *netlink) setRules(on bool, priority, table, mark uint32) error {
	for _, v6 := range []bool{false, true} {
		for _, b := range ruleBodies(v6, priority, table, mark) {
			// A run that was cut short leaves its rules behind.
			for n.do(unix.RTM_DELRULE, 0, b, nil) == nil {
			}
			if !on {
				continue
			}
			if err := n.do(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, b, nil); err != nil {
				if v6 && errors.Is(err, unix.EAFNOSUPPORT) {
					continue
				}
				return fmt.Errorf("routing rule: %w", err)
			}
		}
	}
	return nil
}

// neighbors lists the hardware addresses of the network's computers.
func (n *netlink) neighbors() (map[netip.Addr]string, error) {
	out := make(map[netip.Addr]string)
	err := n.do(unix.RTM_GETNEIGH, unix.NLM_F_DUMP, make([]byte, 12), func(_ uint16, b []byte) {
		if len(b) < 12 {
			return
		}
		var ip netip.Addr
		mac := ""
		attrs(b[12:], func(kind uint16, d []byte) {
			switch kind {
			case unix.NDA_DST:
				ip, _ = netip.AddrFromSlice(d)
			case unix.NDA_LLADDR:
				if len(d) == 6 {
					mac = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", d[0], d[1], d[2], d[3], d[4], d[5])
				}
			}
		})
		if ip.IsValid() && mac != "" {
			out[ip] = mac
		}
	})
	return out, err
}

// hasDefault reports whether the main table leads to the internet.
func (n *netlink) hasDefault(v6 bool) bool {
	found := false
	n.do(unix.RTM_GETROUTE, unix.NLM_F_DUMP, append([]byte{family(v6)}, make([]byte, 11)...), func(_ uint16, b []byte) {
		if len(b) < 12 || b[0] != family(v6) || b[1] != 0 || b[7] != unix.RTN_UNICAST {
			return
		}
		table := uint32(b[4])
		attrs(b[12:], func(kind uint16, d []byte) {
			if kind == unix.RTA_TABLE && len(d) == 4 {
				table = native.Uint32(d)
			}
		})
		found = found || table == unix.RT_TABLE_MAIN
	})
	return found
}

// watch calls f after the system's addresses or routes change, until the
// returned function is called.
func watch(f func()) (func(), error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	groups := uint32(unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "netlink")
	go func() {
		b := make([]byte, 1<<16)
		for {
			// An overflow means that much changed.
			if _, err := file.Read(b); err != nil && !errors.Is(err, unix.ENOBUFS) {
				return
			}
			f()
		}
	}()
	return func() { file.Close() }, nil
}
