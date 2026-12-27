//go:build linux

package transport

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	udpGROBatchSlots   = 16
	udpGROBufSize      = 65536
	udpGROCmsgSize     = 64
	maxGSOPayloadBytes = 65000
	cmsgHdrSize64      = 16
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

	readFn   func(uintptr) bool
	curCount int
	curN     int
	curErr   error

	// UDP_GRO super-packet receive slots and drain cursor.
	groBufs  [udpGROBatchSlots][]byte
	groCmsgs [udpGROBatchSlots][udpGROCmsgSize]byte
	groCount int
	groIdx   int
	groOff   int
	groLen   int
	groSeg   int
	groAddr  netip.AddrPort
}

func (rx *rxBatchState) readFD(fd uintptr) bool {
	for {
		r1, _, errno := unix.Syscall6(
			unix.SYS_RECVMMSG,
			fd,
			uintptr(unsafe.Pointer(&rx.msgs[0])),
			uintptr(rx.curCount),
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
			rx.curErr = errno
			return true
		}
		rx.curN = int(r1)
		return true
	}
}

type txBatchState struct {
	inited      bool
	msgs        [MaxBatchSize]mmsghdr
	iovs        [MaxBatchSize]unix.Iovec
	addrs       [MaxBatchSize][28]byte
	lastAP      netip.AddrPort
	lastSA      [28]byte
	lastNamelen uint32

	mmsgWriteFn func(uintptr) bool
	mmsgSent    int
	mmsgCount   int
	mmsgErr     error

	gsoMsg     unix.Msghdr
	gsoIovs    [MaxBatchSize]unix.Iovec
	gsoAddr    [28]byte
	gsoCmsg    [32]byte
	gsoWriteFn func(uintptr) bool
	gsoErr     error
}

func (tx *txBatchState) ensureInit() {
	if tx.inited {
		return
	}
	for i := range MaxBatchSize {
		tx.msgs[i] = mmsghdr{
			Hdr: unix.Msghdr{
				Name:   &tx.addrs[i][0],
				Iov:    &tx.iovs[i],
				Iovlen: 1,
			},
		}
	}
	binary.NativeEndian.PutUint64(tx.gsoCmsg[0:8], uint64(unix.CmsgLen(2)))
	binary.NativeEndian.PutUint32(tx.gsoCmsg[8:12], unix.SOL_UDP)
	binary.NativeEndian.PutUint32(tx.gsoCmsg[12:16], unix.UDP_SEGMENT)
	tx.gsoMsg = unix.Msghdr{
		Name:       &tx.gsoAddr[0],
		Iov:        &tx.gsoIovs[0],
		Control:    &tx.gsoCmsg[0],
		Controllen: uint64(unix.CmsgSpace(2)),
	}
	tx.mmsgWriteFn = tx.mmsgWriteFD
	tx.gsoWriteFn = tx.gsoWriteFD
	tx.inited = true
}

func (tx *txBatchState) mmsgWriteFD(fd uintptr) bool {
	for tx.mmsgSent < tx.mmsgCount {
		r1, _, errno := unix.Syscall6(
			unix.SYS_SENDMMSG,
			fd,
			uintptr(unsafe.Pointer(&tx.msgs[tx.mmsgSent])),
			uintptr(tx.mmsgCount-tx.mmsgSent),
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
			tx.mmsgErr = errno
			return true
		}
		if r1 == 0 {
			return false
		}
		tx.mmsgSent += int(r1)
	}
	return true
}

func (tx *txBatchState) gsoWriteFD(fd uintptr) bool {
	for {
		_, _, errno := unix.Syscall6(
			unix.SYS_SENDMSG,
			fd,
			uintptr(unsafe.Pointer(&tx.gsoMsg)),
			unix.MSG_DONTWAIT,
			0,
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
			tx.gsoErr = errno
		}
		return true
	}
}

type udpBatchConn struct {
	conn           *net.UDPConn
	rawConn        syscall.RawConn
	ipv4Only       bool
	udpGRO         bool
	udpGSO         bool
	udpGSODisabled atomic.Bool
}

func newUDPBatchConn(conn *net.UDPConn, enableGSO, enableGRO bool) (*udpBatchConn, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var ipv4Only bool
	var udpGRO bool
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sa, err := unix.Getsockname(int(fd))
		if err != nil {
			sockErr = err
			return
		}
		_, ipv4Only = sa.(*unix.SockaddrInet4)
		if enableGRO {
			if err := unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1); err == nil {
				udpGRO = true
			}
		}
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
		udpGRO:   udpGRO,
		udpGSO:   enableGSO,
	}, nil
}

// UsesExternalRxBufs reports whether ReadBatch returns zero-copy sub-slices
// backed by rxBatchState's internal UDP_GRO buffers instead of writing into caller buffers.
func (b *udpBatchConn) UsesExternalRxBufs() bool {
	return b.udpGRO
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

func extractUDPGROSize(ctrl []byte) int {
	for off := 0; off+cmsgHdrSize64 <= len(ctrl); {
		clen := int(binary.NativeEndian.Uint64(ctrl[off : off+8]))
		if clen < cmsgHdrSize64 || off+clen > len(ctrl) {
			break
		}
		level := int32(binary.NativeEndian.Uint32(ctrl[off+8 : off+12]))
		typ := int32(binary.NativeEndian.Uint32(ctrl[off+12 : off+16]))
		if level == unix.SOL_UDP && typ == unix.UDP_GRO && clen >= cmsgHdrSize64+2 {
			return int(binary.NativeEndian.Uint16(ctrl[off+cmsgHdrSize64 : off+cmsgHdrSize64+2]))
		}
		next := off + ((clen + 7) &^ 7)
		if next <= off {
			break
		}
		off = next
	}
	return 0
}

func (rx *rxBatchState) drainGRO(bufs [][]byte, sizes []int, addrs []netip.AddrPort, maxOut int) int {
	out := 0
	for out < maxOut && rx.groIdx < rx.groCount {
		if rx.groOff == 0 {
			i := rx.groIdx
			total := int(rx.msgs[i].Len)
			if total <= 0 {
				rx.groIdx++
				continue
			}
			rx.groLen = total
			rx.groAddr = decodeSockaddr(&rx.addrs[i], rx.msgs[i].Hdr.Namelen)
			seg := 0
			if rx.msgs[i].Hdr.Controllen > 0 {
				clen := min(int(rx.msgs[i].Hdr.Controllen), udpGROCmsgSize)
				seg = extractUDPGROSize(rx.groCmsgs[i][:clen])
			}
			if seg <= 0 || seg >= total {
				seg = total
			}
			rx.groSeg = seg
		}

		end := min(rx.groOff+rx.groSeg, rx.groLen)
		bufs[out] = rx.groBufs[rx.groIdx][rx.groOff:end:end]
		sizes[out] = end - rx.groOff
		addrs[out] = rx.groAddr
		out++
		rx.groOff = end
		if rx.groOff >= rx.groLen {
			rx.groIdx++
			rx.groOff = 0
		}
	}
	return out
}

func (b *udpBatchConn) readBatchGRO(rx *rxBatchState, bufs [][]byte, sizes []int, addrs []netip.AddrPort, maxOut int) (int, error) {
	if rx.readFn == nil {
		rx.readFn = rx.readFD
	}
	if !rx.inited {
		for i := range udpGROBatchSlots {
			rx.groBufs[i] = make([]byte, udpGROBufSize)
			rx.iovs[i] = unix.Iovec{
				Base: &rx.groBufs[i][0],
				Len:  udpGROBufSize,
			}
			rx.msgs[i] = mmsghdr{
				Hdr: unix.Msghdr{
					Name:       &rx.addrs[i][0],
					Namelen:    uint32(len(rx.addrs[i])),
					Iov:        &rx.iovs[i],
					Iovlen:     1,
					Control:    &rx.groCmsgs[i][0],
					Controllen: udpGROCmsgSize,
				},
			}
		}
		rx.inited = true
		rx.lastN = 0
	}

	if rx.groIdx < rx.groCount {
		if n := rx.drainGRO(bufs, sizes, addrs, maxOut); n > 0 {
			return n, nil
		}
	}

	for {
		for i := range rx.lastN {
			rx.msgs[i].Hdr.Namelen = uint32(len(rx.addrs[i]))
			rx.msgs[i].Hdr.Controllen = udpGROCmsgSize
			rx.msgs[i].Len = 0
		}
		rx.lastN = 0
		rx.curCount = udpGROBatchSlots
		rx.curN = 0
		rx.curErr = nil

		if err := b.rawConn.Read(rx.readFn); err != nil {
			return 0, err
		}
		if rx.curErr != nil {
			return 0, rx.curErr
		}
		rx.lastN = rx.curN
		rx.groCount = rx.curN
		rx.groIdx = 0
		rx.groOff = 0

		if n := rx.drainGRO(bufs, sizes, addrs, maxOut); n > 0 {
			return n, nil
		}
	}
}

func (b *udpBatchConn) ReadBatch(rx *rxBatchState, bufs [][]byte, sizes []int, addrs []netip.AddrPort) (int, error) {
	count := min(len(bufs), len(sizes), len(addrs), MaxBatchSize)
	if count == 0 {
		return 0, nil
	}
	if b.udpGRO {
		return b.readBatchGRO(rx, bufs, sizes, addrs, count)
	}
	if rx.readFn == nil {
		rx.readFn = rx.readFD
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

	rx.curCount = count
	rx.curN = 0
	rx.curErr = nil
	if err := b.rawConn.Read(rx.readFn); err != nil {
		return 0, err
	}
	if rx.curErr != nil {
		return 0, rx.curErr
	}
	n := rx.curN
	rx.lastN = n
	for i := range n {
		sizes[i] = int(rx.msgs[i].Len)
		addrs[i] = decodeSockaddr(&rx.addrs[i], rx.msgs[i].Hdr.Namelen)
	}
	return n, nil
}

func (b *udpBatchConn) writeSendmmsg(tx *txBatchState, pkts [][]byte, addrs []netip.AddrPort) error {
	count := len(pkts)
	if count == 0 {
		return nil
	}
	if count == 1 {
		_, err := b.conn.WriteToUDPAddrPort(pkts[0], addrs[0])
		return err
	}
	tx.ensureInit()
	for i := range count {
		pkt := pkts[i]
		ap := addrs[i]
		if ap != tx.lastAP || tx.lastNamelen == 0 {
			tx.lastNamelen = encodeSockaddr(&tx.lastSA, ap, b.ipv4Only)
			tx.lastAP = ap
		}
		tx.addrs[i] = tx.lastSA
		tx.msgs[i].Hdr.Namelen = tx.lastNamelen
		tx.iovs[i] = unix.Iovec{
			Base: &pkt[0],
			Len:  uint64(len(pkt)),
		}
	}

	tx.mmsgSent = 0
	tx.mmsgCount = count
	for tx.mmsgSent < tx.mmsgCount {
		tx.mmsgErr = nil
		if err := b.rawConn.Write(tx.mmsgWriteFn); err != nil {
			return err
		}
		if tx.mmsgErr != nil {
			return tx.mmsgErr
		}
	}
	return nil
}

func (b *udpBatchConn) writeGSORun(tx *txBatchState, pkts [][]byte, dst netip.AddrPort, segLen int) error {
	runLen := len(pkts)
	tx.ensureInit()
	if dst != tx.lastAP || tx.lastNamelen == 0 {
		tx.lastNamelen = encodeSockaddr(&tx.lastSA, dst, b.ipv4Only)
		tx.lastAP = dst
	}
	tx.gsoAddr = tx.lastSA
	tx.gsoMsg.Namelen = tx.lastNamelen
	tx.gsoMsg.Iovlen = uint64(runLen)
	for i := range runLen {
		pkt := pkts[i]
		tx.gsoIovs[i] = unix.Iovec{
			Base: &pkt[0],
			Len:  uint64(len(pkt)),
		}
	}
	binary.NativeEndian.PutUint16(tx.gsoCmsg[cmsgHdrSize64:cmsgHdrSize64+2], uint16(segLen))

	tx.gsoErr = nil
	if err := b.rawConn.Write(tx.gsoWriteFn); err != nil {
		return err
	}
	if tx.gsoErr != nil {
		if tx.gsoErr == unix.EIO || tx.gsoErr == unix.EINVAL || tx.gsoErr == unix.ENOPROTOOPT {
			b.udpGSODisabled.Store(true)
			var dsts [MaxBatchSize]netip.AddrPort
			for i := range runLen {
				dsts[i] = dst
			}
			return b.writeSendmmsg(tx, pkts, dsts[:runLen])
		}
		if tx.gsoErr == unix.EMSGSIZE {
			var dsts [MaxBatchSize]netip.AddrPort
			for i := range runLen {
				dsts[i] = dst
			}
			return b.writeSendmmsg(tx, pkts, dsts[:runLen])
		}
		return tx.gsoErr
	}
	return nil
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
	if !b.udpGSO || b.udpGSODisabled.Load() {
		return b.writeSendmmsg(tx, pkts[:count], addrs[:count])
	}

	var firstErr error
	singStart := -1
	i := 0
	for i < count {
		segLen := len(pkts[i])
		dst := addrs[i]
		runEnd := i + 1
		total := segLen
		if segLen > 0 {
			for runEnd < count && addrs[runEnd] == dst && runEnd-i < MaxBatchSize {
				l := len(pkts[runEnd])
				if l == 0 || l > segLen || total+l > maxGSOPayloadBytes {
					break
				}
				total += l
				runEnd++
				if l < segLen {
					break
				}
			}
		}
		if runEnd-i >= 2 {
			if singStart >= 0 {
				if err := b.writeSendmmsg(tx, pkts[singStart:i], addrs[singStart:i]); err != nil && firstErr == nil {
					firstErr = err
				}
				singStart = -1
			}
			if err := b.writeGSORun(tx, pkts[i:runEnd], dst, segLen); err != nil && firstErr == nil {
				firstErr = err
			}
			i = runEnd
			continue
		}
		if singStart < 0 {
			singStart = i
		}
		i++
	}
	if singStart >= 0 {
		if err := b.writeSendmmsg(tx, pkts[singStart:count], addrs[singStart:count]); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
