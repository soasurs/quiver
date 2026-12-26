//go:build linux

package transport

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// mmsghdr matches the 64-bit Linux struct mmsghdr ABI (sizeof == 64 on amd64/arm64).
type mmsghdr struct {
	Hdr unix.Msghdr
	Len uint32
	_   [4]byte
}

type rxBatchState struct {
	msgs        [MaxBatchSize]mmsghdr
	iovs        [MaxBatchSize]unix.Iovec
	addrs       [MaxBatchSize][28]byte
	inited      bool
	lastCount   int
	lastN       int
	firstBufPtr *byte
	firstBufLen int
}

type txBatchState struct {
	msgs  [MaxBatchSize]mmsghdr
	iovs  [MaxBatchSize]unix.Iovec
	addrs [MaxBatchSize][28]byte
}

type udpBatchConn struct {
	conn     *net.UDPConn
	rawConn  syscall.RawConn
	ipv4Only bool
}

func newUDPBatchConn(conn *net.UDPConn) (*udpBatchConn, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var ipv4Only bool
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sa, err := unix.Getsockname(int(fd))
		if err != nil {
			sockErr = err
			return
		}
		_, ipv4Only = sa.(*unix.SockaddrInet4)
	}); err != nil {
		return nil, err
	}
	if sockErr != nil {
		return nil, sockErr
	}
	return &udpBatchConn{
		conn:     conn,
		rawConn:  raw,
		ipv4Only: ipv4Only,
	}, nil
}

func encodeSockaddr(dst *[28]byte, ap netip.AddrPort, ipv4Only bool) uint32 {
	if ipv4Only {
		binary.NativeEndian.PutUint16(dst[0:2], unix.AF_INET)
		binary.BigEndian.PutUint16(dst[2:4], ap.Port())
		a4 := ap.Addr().Unmap().As4()
		copy(dst[4:8], a4[:])
		clear(dst[8:16])
		return 16
	}
	// Dual-stack AF_INET6 socket: encode IPv4 as ::ffff:a.b.c.d (IPv4-mapped IPv6).
	binary.NativeEndian.PutUint16(dst[0:2], unix.AF_INET6)
	binary.BigEndian.PutUint16(dst[2:4], ap.Port())
	clear(dst[4:8]) // flowinfo
	a16 := ap.Addr().As16()
	copy(dst[8:24], a16[:])
	clear(dst[24:28]) // scope_id
	return 28
}

func decodeSockaddr(src *[28]byte, namelen uint32) netip.AddrPort {
	if namelen < 8 {
		return netip.AddrPort{}
	}
	fam := binary.NativeEndian.Uint16(src[0:2])
	port := binary.BigEndian.Uint16(src[2:4])
	switch fam {
	case unix.AF_INET:
		if namelen < 8 {
			return netip.AddrPort{}
		}
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(src[4:8])), port)
	case unix.AF_INET6:
		if namelen < 24 {
			return netip.AddrPort{}
		}
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(src[8:24])).Unmap(), port)
	default:
		return netip.AddrPort{}
	}
}

func (b *udpBatchConn) ReadBatch(rx *rxBatchState, bufs [][]byte, sizes []int, addrs []netip.AddrPort) (int, error) {
	count := min(len(bufs), len(sizes), len(addrs), MaxBatchSize)
	if count == 0 {
		return 0, nil
	}
	firstPtr := &bufs[0][0]
	firstLen := len(bufs[0])
	if !rx.inited || rx.lastCount != count || rx.firstBufPtr != firstPtr || rx.firstBufLen != firstLen {
		for i := range count {
			rx.iovs[i] = unix.Iovec{
				Base: &bufs[i][0],
				Len:  uint64(len(bufs[i])),
			}
			rx.msgs[i] = mmsghdr{
				Hdr: unix.Msghdr{
					Name:    &rx.addrs[i][0],
					Namelen: uint32(len(rx.addrs[i])),
					Iov:     &rx.iovs[i],
					Iovlen:  1,
				},
			}
		}
		rx.inited = true
		rx.lastCount = count
		rx.firstBufPtr = firstPtr
		rx.firstBufLen = firstLen
		rx.lastN = 0
	} else {
		for i := range rx.lastN {
			rx.msgs[i].Hdr.Namelen = uint32(len(rx.addrs[i]))
			rx.msgs[i].Len = 0
		}
		rx.lastN = 0
	}

	var n int
	var callErr error
	readErr := b.rawConn.Read(func(fd uintptr) bool {
		for {
			r1, _, errno := unix.Syscall6(
				unix.SYS_RECVMMSG,
				fd,
				uintptr(unsafe.Pointer(&rx.msgs[0])),
				uintptr(count),
				unix.MSG_DONTWAIT,
				0,
				0,
			)
			if errno == unix.EINTR {
				continue
			}
			if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
				return false
			}
			if errno != 0 {
				callErr = errno
				return true
			}
			n = int(r1)
			return true
		}
	})
	if readErr != nil {
		return 0, readErr
	}
	if callErr != nil {
		return 0, callErr
	}
	rx.lastN = n
	for i := range n {
		sizes[i] = int(rx.msgs[i].Len)
		addrs[i] = decodeSockaddr(&rx.addrs[i], rx.msgs[i].Hdr.Namelen)
	}
	return n, nil
}

func (b *udpBatchConn) WriteBatch(tx *txBatchState, pkts [][]byte, addrs []netip.AddrPort) error {
	count := min(len(pkts), len(addrs), MaxBatchSize)
	if count == 0 {
		return nil
	}
	if count == 1 {
		_, err := b.conn.WriteToUDPAddrPort(pkts[0], addrs[0])
		return err
	}
	for i := range count {
		pkt := pkts[i]
		namelen := encodeSockaddr(&tx.addrs[i], addrs[i], b.ipv4Only)
		tx.iovs[i] = unix.Iovec{
			Base: &pkt[0],
			Len:  uint64(len(pkt)),
		}
		tx.msgs[i] = mmsghdr{
			Hdr: unix.Msghdr{
				Name:    &tx.addrs[i][0],
				Namelen: namelen,
				Iov:     &tx.iovs[i],
				Iovlen:  1,
			},
		}
	}

	sent := 0
	for sent < count {
		var callErr error
		writeErr := b.rawConn.Write(func(fd uintptr) bool {
			for sent < count {
				r1, _, errno := unix.Syscall6(
					unix.SYS_SENDMMSG,
					fd,
					uintptr(unsafe.Pointer(&tx.msgs[sent])),
					uintptr(count-sent),
					unix.MSG_DONTWAIT,
					0,
					0,
				)
				if errno == unix.EINTR {
					continue
				}
				if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
					return false
				}
				if errno != 0 {
					callErr = errno
					return true
				}
				if r1 == 0 {
					return false
				}
				sent += int(r1)
			}
			return true
		})
		if writeErr != nil {
			return writeErr
		}
		if callErr != nil {
			return callErr
		}
	}
	return nil
}
