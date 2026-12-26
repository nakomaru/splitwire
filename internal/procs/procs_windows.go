package procs

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"splitwire/internal/packet"
	"splitwire/internal/route"
)

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	getExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	getExtendedUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tableOwnerPIDAll = 5 // TCP_TABLE_OWNER_PID_ALL
	tableOwnerPIDUDP = 1 // UDP_TABLE_OWNER_PID
)

// Finder finds the programs behind connections.
type Finder struct {
	tree tree
	stop chan struct{}
	done sync.WaitGroup
	list batcher[struct{}]
	// owners has a batcher for each kind of socket table.
	owners [4]batcher[map[owner]uint32]
}

// owner is an app's end of a connection. TCP tables also name the far end,
// which tells connections from one port apart.
type owner struct {
	local, remote netip.AddrPort
}

// watchEvery is how often the finder looks at the running processes, so
// that it knows a launcher that has ended by the time its game connects.
const watchEvery = time.Second

// NewFinder starts a finder.
func NewFinder() *Finder {
	f := &Finder{stop: make(chan struct{})}
	f.refresh()
	f.done.Go(func() {
		t := time.NewTicker(watchEvery)
		defer t.Stop()
		for {
			select {
			case <-f.stop:
				return
			case <-t.C:
				f.refresh()
			}
		}
	})
	return f
}

// Close stops the finder.
func (f *Finder) Close() { close(f.stop); f.done.Wait() }

// Find names the program that owns the flow from src to dst, and reports
// false when Windows failed to tell. A flow that no socket here owns has an
// App without paths: it comes from a virtual machine, or from a socket that
// closed at once.
func (f *Finder) Find(proto uint8, src, dst netip.AddrPort) (route.App, bool) {
	pid, ok := f.pid(proto, src, dst)
	if pid == 0 {
		return route.App{}, ok
	}
	a, ok := f.tree.app(pid)
	if !ok {
		f.refresh()
		a, ok = f.tree.app(pid)
	}
	return a, ok
}

// pid is the owner's process, or 0 for none. It reports false when a table
// could not be read.
func (f *Finder) pid(proto uint8, src, dst netip.AddrPort) (uint32, bool) {
	v6, kind := src.Addr().Is6(), 0
	if v6 {
		kind = 1
	}
	switch proto {
	case packet.TCP:
		t := f.owners[kind].get(func() map[owner]uint32 { return tcpOwners(v6) })
		return t[owner{src, dst}], t != nil
	case packet.UDP:
		t := f.owners[2+kind].get(func() map[owner]uint32 { return udpOwners(v6) })
		if p := t[owner{local: src}]; p != 0 || t == nil {
			return p, t != nil
		}
		// Most sockets do not name an address.
		any := netip.IPv4Unspecified()
		if v6 {
			any = netip.IPv6Unspecified()
		}
		if p := t[owner{local: netip.AddrPortFrom(any, src.Port())}]; p != 0 || v6 {
			return p, true
		}
		// An IPv6 socket can carry IPv4 too, and then only its own table
		// shows it.
		t = f.owners[3].get(func() map[owner]uint32 { return udpOwners(true) })
		return t[owner{local: netip.AddrPortFrom(netip.IPv6Unspecified(), src.Port())}], t != nil
	}
	return 0, true
}

// table reads one of the tables that iphlpapi has, or returns nil.
func table(p *windows.LazyProc, v6 bool, class uintptr) []byte {
	family := uintptr(windows.AF_INET)
	if v6 {
		family = windows.AF_INET6
	}
	size := uint32(64 << 10)
	for range 5 {
		b := make([]byte, size)
		r, _, _ := p.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		switch windows.Errno(r) {
		case 0:
			return b
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += size / 4 // it may grow until the next call
		default:
			return nil
		}
	}
	return nil
}

// rows calls f with each row of a table.
func rows(b []byte, size int, f func([]byte)) {
	if len(b) < 4 {
		return
	}
	n := int(binary.LittleEndian.Uint32(b))
	for i := 0; i < n && 4+(i+1)*size <= len(b); i++ {
		f(b[4+i*size:])
	}
}

func port(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

func tcpOwners(v6 bool) map[owner]uint32 {
	b := table(getExtendedTCPTable, v6, tableOwnerPIDAll)
	if b == nil {
		return nil
	}
	m := make(map[owner]uint32)
	if v6 {
		// MIB_TCP6ROW_OWNER_PID: local address, scope and port, the same
		// of the far end, state and owner.
		rows(b, 56, func(r []byte) {
			m[owner{netip.AddrPortFrom(netip.AddrFrom16([16]byte(r)), port(r[20:])),
				netip.AddrPortFrom(netip.AddrFrom16([16]byte(r[24:])), port(r[44:]))}] = binary.LittleEndian.Uint32(r[52:])
		})
		return m
	}
	// MIB_TCPROW_OWNER_PID: state, local address and port, the same of the
	// far end, owner.
	rows(b, 24, func(r []byte) {
		m[owner{netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[4:])), port(r[8:])),
			netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[12:])), port(r[16:]))}] = binary.LittleEndian.Uint32(r[20:])
	})
	return m
}

func udpOwners(v6 bool) map[owner]uint32 {
	b := table(getExtendedUDPTable, v6, tableOwnerPIDUDP)
	if b == nil {
		return nil
	}
	m := make(map[owner]uint32)
	if v6 {
		// MIB_UDP6ROW_OWNER_PID: address, scope, port, owner.
		rows(b, 28, func(r []byte) {
			m[owner{local: netip.AddrPortFrom(netip.AddrFrom16([16]byte(r)), port(r[20:]))}] = binary.LittleEndian.Uint32(r[24:])
		})
		return m
	}
	// MIB_UDPROW_OWNER_PID: address, port, owner.
	rows(b, 12, func(r []byte) {
		m[owner{local: netip.AddrPortFrom(netip.AddrFrom4([4]byte(r)), port(r[4:]))}] = binary.LittleEndian.Uint32(r[8:])
	})
	return m
}

// refresh looks at the running processes.
func (f *Finder) refresh() {
	f.list.get(func() struct{} {
		if l := list(); l != nil {
			f.tree.update(time.Now(), l, describe)
		}
		return struct{}{}
	})
}

// list is every process with its parent. The listing has no start times, so
// an ID that the same program with the same parent uses again goes unnoticed,
// which changes nothing.
func list() []process {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	var out []process
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		exe := windows.UTF16ToString(e.ExeFile[:])
		out = append(out, process{pid: e.ProcessID, parent: e.ParentProcessID, exe: exe, path: exe})
	}
	return out
}

// describe finds the full path and start time of p. A process that cannot
// be opened keeps its file's name.
func describe(p *process) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p.pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
		p.path = windows.UTF16ToString(buf[:n])
	}
	var created, ended, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &ended, &kernel, &user) == nil {
		p.started = uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	}
}
