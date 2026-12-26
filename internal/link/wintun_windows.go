package link

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Wintun is a network adapter of Windows. Its driver hands packets over
// through two rings in memory that both sides see, so that a busy adapter
// costs no switch into the system per packet.
type Wintun struct {
	dll     *wintunDLL
	adapter uintptr
	session uintptr
	event   windows.Handle
	mtu     int

	// life is held shared while the session is in use.
	life   sync.RWMutex
	closed bool

	size  uint32
	raw   []uintptr
	batch [][]byte
	last  time.Time
}

// ringSize is the size of each ring, a power of two from 128 KiB to 64 MiB.
const ringSize = 8 << 20

type wintunDLL struct {
	createAdapter, closeAdapter, adapterLUID, driverVersion             *windows.Proc
	startSession, endSession, waitEvent                                 *windows.Proc
	receivePacket, releaseReceivePacket, allocateSendPacket, sendPacket *windows.Proc
}

func loadWintun(path string) (*wintunDLL, error) {
	h, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", path, err)
	}
	dll := &windows.DLL{Name: path, Handle: h}
	w := new(wintunDLL)
	for name, p := range map[string]**windows.Proc{
		"WintunCreateAdapter": &w.createAdapter, "WintunCloseAdapter": &w.closeAdapter,
		"WintunGetAdapterLUID": &w.adapterLUID, "WintunGetRunningDriverVersion": &w.driverVersion,
		"WintunStartSession": &w.startSession, "WintunEndSession": &w.endSession, "WintunGetReadWaitEvent": &w.waitEvent,
		"WintunReceivePacket": &w.receivePacket, "WintunReleaseReceivePacket": &w.releaseReceivePacket,
		"WintunAllocateSendPacket": &w.allocateSendPacket, "WintunSendPacket": &w.sendPacket,
	} {
		if *p, err = dll.FindProc(name); err != nil {
			return nil, err
		}
	}
	return w, nil
}

// NewWintun creates an adapter through the wintun.dll at path. It installs
// the driver when that is missing, which needs administrator rights.
func NewWintun(path, name, kind string, guid *windows.GUID, mtu int) (*Wintun, error) {
	dll, err := loadWintun(path)
	if err != nil {
		return nil, err
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	k, err := windows.UTF16PtrFromString(kind)
	if err != nil {
		return nil, err
	}
	w := &Wintun{dll: dll, mtu: mtu}
	w.adapter, _, err = dll.createAdapter.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(k)), uintptr(unsafe.Pointer(guid)))
	if w.adapter == 0 {
		return nil, fmt.Errorf("create the adapter: %w", err)
	}
	w.session, _, err = dll.startSession.Call(w.adapter, ringSize)
	if w.session == 0 {
		dll.closeAdapter.Call(w.adapter)
		return nil, fmt.Errorf("start the adapter: %w", err)
	}
	e, _, _ := dll.waitEvent.Call(w.session)
	w.event = windows.Handle(e)
	return w, nil
}

// LUID identifies the adapter to Windows.
func (w *Wintun) LUID() (luid uint64) {
	w.dll.adapterLUID.Call(w.adapter, uintptr(unsafe.Pointer(&luid)))
	return luid
}

// DriverVersion is the version of the running driver.
func (w *Wintun) DriverVersion() string {
	v, _, _ := w.dll.driverVersion.Call()
	return fmt.Sprintf("%d.%d", v>>16&0xffff, v&0xffff)
}

const (
	maxBatch = 128
	// stayAwake is how long a reader looks for more packets before it asks
	// Windows to wake it, which takes longer than this. It looks only while
	// packets come in quick succession.
	stayAwake = 40 * time.Microsecond
	busy      = 200 * time.Microsecond
)

// Read implements Device.
func (w *Wintun) Read(f func([][]byte)) error {
	for {
		n, err := w.receive(f)
		if err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		if start := time.Now(); start.Sub(w.last) < busy {
			for time.Since(start) < stayAwake {
				if n, err := w.receive(f); n > 0 || err != nil {
					return err
				}
			}
		}
		if _, err := windows.WaitForSingleObject(w.event, windows.INFINITE); err != nil {
			return err
		}
	}
}

// receive calls f with the packets that are there and returns how many.
func (w *Wintun) receive(f func([][]byte)) (int, error) {
	w.life.RLock()
	defer w.life.RUnlock()
	if w.closed {
		return 0, net.ErrClosed
	}
	w.batch, w.raw = w.batch[:0], w.raw[:0]
	for len(w.batch) < maxBatch {
		p, _, errno := syscall.SyscallN(w.dll.receivePacket.Addr(), w.session, uintptr(unsafe.Pointer(&w.size)))
		if p == 0 {
			if errno != windows.ERROR_NO_MORE_ITEMS {
				return 0, fmt.Errorf("read the adapter: %w", errno)
			}
			break
		}
		w.raw = append(w.raw, p)
		w.batch = append(w.batch, unsafe.Slice(*(**byte)(unsafe.Pointer(&p)), w.size))
	}
	if len(w.batch) == 0 {
		return 0, nil
	}
	f(w.batch)
	for _, p := range w.raw {
		syscall.SyscallN(w.dll.releaseReceivePacket.Addr(), w.session, p)
	}
	w.last = time.Now()
	return len(w.batch), nil
}

// Write implements Device.
func (w *Wintun) Write(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	w.life.RLock()
	defer w.life.RUnlock()
	if w.closed {
		return net.ErrClosed
	}
	p, _, errno := syscall.SyscallN(w.dll.allocateSendPacket.Addr(), w.session, uintptr(len(b)))
	if p == 0 {
		if errors.Is(errno, windows.ERROR_BUFFER_OVERFLOW) {
			return nil // the ring is full, and the packet is lost
		}
		return fmt.Errorf("write to the adapter: %w", errno)
	}
	copy(unsafe.Slice(*(**byte)(unsafe.Pointer(&p)), len(b)), b)
	syscall.SyscallN(w.dll.sendPacket.Addr(), w.session, p)
	return nil
}

// MTU implements Device.
func (w *Wintun) MTU() int { return w.mtu }

// Close removes the adapter.
func (w *Wintun) Close() error {
	w.life.Lock()
	defer w.life.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	// A reader that waits finds the session closed.
	windows.SetEvent(w.event)
	w.dll.endSession.Call(w.session)
	w.dll.closeAdapter.Call(w.adapter)
	return nil
}
