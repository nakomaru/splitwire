package udpio

import (
	"encoding/binary"
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Values of ws2ipdef.h and mswsock.h. Windows 10 version 2004 added them.
const (
	udpSendMsgSize          = 2
	udpRecvMaxCoalescedSize = 3
	udpCoalescedInfo        = 3
)

// cmsghdr is WSACMSGHDR. Its data follows at the next multiple of the
// pointer size.
type cmsghdr struct {
	len         uintptr
	level, kind int32
}

const (
	headerSize  = int(unsafe.Sizeof(cmsghdr{}))
	controlSize = 64
)

func align(n int) int {
	return (n + int(unsafe.Sizeof(uintptr(0))) - 1) &^ (int(unsafe.Sizeof(uintptr(0))) - 1)
}

func enableOffload(rc syscall.RawConn) bool {
	ok := false
	rc.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		_, err := windows.GetsockoptInt(h, windows.IPPROTO_UDP, udpSendMsgSize)
		ok = err == nil
		windows.SetsockoptInt(h, windows.IPPROTO_UDP, udpRecvMaxCoalescedSize, BufferSize)
	})
	return ok
}

func putSegmentSize(b []byte, size int) []byte {
	h := (*cmsghdr)(unsafe.Pointer(&b[0]))
	h.len, h.level, h.kind = uintptr(align(headerSize)+4), windows.IPPROTO_UDP, udpSendMsgSize
	binary.NativeEndian.PutUint32(b[align(headerSize):], uint32(size))
	return b[:align(headerSize)+align(4)]
}

func segmentSize(oob []byte) int {
	for len(oob) >= headerSize {
		h := (*cmsghdr)(unsafe.Pointer(&oob[0]))
		n := int(h.len)
		if n < headerSize || n > len(oob) {
			return 0
		}
		if h.level == windows.IPPROTO_UDP && h.kind == udpCoalescedInfo && n >= align(headerSize)+4 {
			return int(binary.NativeEndian.Uint32(oob[align(headerSize):]))
		}
		oob = oob[min(align(n), len(oob)):]
	}
	return 0
}

func offloadRefused(err error) bool {
	return errors.Is(err, windows.WSAEINVAL) || errors.Is(err, windows.WSAEOPNOTSUPP) || errors.Is(err, windows.WSAEMSGSIZE)
}
