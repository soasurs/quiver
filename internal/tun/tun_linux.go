//go:build linux

package tun

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	tunDevice      = "/dev/net/tun"
	ifReqSize      = 40
	tunBatchSize   = 64
	rawReadBufSize = VirtioNetHdrSize + maxGROPacketSize + 64
)

type linuxTUN struct {
	name    string
	mtu     int
	file    *os.File
	rawConn syscall.RawConn
	vnetHdr bool

	readMu     sync.Mutex
	readBuf    [rawReadBufSize]byte
	pending    [][]byte
	pendIdx    int
	pendBufs   [][]byte
	pendSz     []int
	rbBufs     [][]byte
	rbSizes    []int
	rbOffset   int
	rbMaxOut   int
	rbTotal    int
	rbErr      error
	rbNoVnetFn func(uintptr) bool
	rbVnetFn   func(uintptr) bool

	writeMu    sync.Mutex
	gro        tcpGROCoalescer
	writePktFn func([]byte) error
	wrBuf      [VirtioNetHdrSize + maxGROPacketSize]byte
}

func openTUNWithFlags(name string, flags uint16) (int, string, error) {
	fd, err := unix.Open(tunDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", fmt.Errorf("tun: open %s: %w", tunDevice, err)
	}
	var ifr [ifReqSize]byte
	copy(ifr[:unix.IFNAMSIZ], name)
	*(*uint16)(unsafe.Pointer(&ifr[unix.IFNAMSIZ])) = flags

	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		_ = unix.Close(fd)
		return -1, "", errno
	}
	return fd, unix.ByteSliceToString(ifr[:unix.IFNAMSIZ]), nil
}

// Open opens or creates a Linux Layer-3 TUN device, enabling IFF_VNET_HDR GSO/GRO when supported.
func Open(name string, mtu int) (Device, error) {
	if mtu <= 0 {
		mtu = 1300
	}

	vnetHdr := false
	usoEnabled := false
	fd, actualName, err := openTUNWithFlags(name, uint16(unix.IFF_TUN|unix.IFF_NO_PI|unix.IFF_VNET_HDR))
	if err == nil {
		hdrSz := int32(VirtioNetHdrSize)
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETVNETHDRSZ), uintptr(unsafe.Pointer(&hdrSz))); errno == 0 {
			offloads := uintptr(unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6 | unix.TUN_F_USO4 | unix.TUN_F_USO6)
			if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETOFFLOAD), offloads); errno != 0 {
				// Retry without UDP GSO/USO on older kernels.
				offloads = uintptr(unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6)
				if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETOFFLOAD), offloads); errno == 0 {
					vnetHdr = true
				}
			} else {
				vnetHdr = true
				usoEnabled = true
			}
		}
		if !vnetHdr {
			_ = unix.Close(fd)
		}
	}
	if !vnetHdr {
		fd, actualName, err = openTUNWithFlags(name, uint16(unix.IFF_TUN|unix.IFF_NO_PI))
		if err != nil {
			return nil, fmt.Errorf("tun: TUNSETIFF %q: %w", name, err)
		}
	}

	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: SetNonblock: %w", err)
	}
	file := os.NewFile(uintptr(fd), tunDevice)
	rawConn, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("tun: SyscallConn: %w", err)
	}
	t := &linuxTUN{
		name:    actualName,
		mtu:     mtu,
		file:    file,
		rawConn: rawConn,
		vnetHdr: vnetHdr,
	}
	t.gro.enableUDP = usoEnabled
	t.rbNoVnetFn = t.readNoVnetFD
	t.rbVnetFn = t.readVnetFD
	t.writePktFn = t.writePkt
	return t, nil
}

func (t *linuxTUN) writePkt(pkt []byte) error {
	_, err := t.file.Write(pkt)
	return err
}

func (t *linuxTUN) readNoVnetFD(fd uintptr) bool {
	for t.rbTotal < t.rbMaxOut {
		rn, err := unix.Read(int(fd), t.rbBufs[t.rbTotal][t.rbOffset:])
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return t.rbTotal > 0
		}
		if err != nil {
			if t.rbTotal == 0 {
				t.rbErr = err
			}
			return true
		}
		if rn == 0 {
			if t.rbTotal == 0 {
				t.rbErr = io.EOF
			}
			return true
		}
		t.rbSizes[t.rbTotal] = rn
		t.rbTotal++
	}
	return true
}

func (t *linuxTUN) readVnetFD(fd uintptr) bool {
	for t.rbTotal < t.rbMaxOut {
		rn, err := unix.Read(int(fd), t.readBuf[:])
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return t.rbTotal > 0
		}
		if err != nil {
			if t.rbTotal == 0 {
				t.rbErr = err
			}
			return true
		}
		if rn == 0 {
			if t.rbTotal == 0 {
				t.rbErr = io.EOF
			}
			return true
		}
		n, splitErr := SplitGSO(t.readBuf[:rn], t.rbBufs[t.rbTotal:t.rbMaxOut], t.rbSizes[t.rbTotal:t.rbMaxOut], t.rbOffset)
		if splitErr == nil {
			t.rbTotal += n
			if n > 1 || t.rbTotal >= t.rbMaxOut {
				return true
			}
			continue
		}
		if errors.Is(splitErr, errBatchSmall) {
			// Overflow safety: if a tiny-MSS 64KB super-packet exceeds remaining capacity, split into internal scratch queue.
			const maxOverflow = 128
			if len(t.pendBufs) < maxOverflow {
				t.pendBufs = make([][]byte, maxOverflow)
				for i := range t.pendBufs {
					t.pendBufs[i] = make([]byte, max(t.mtu, 1500)+64)
				}
				t.pendSz = make([]int, maxOverflow)
			}
			overflowN, overflowErr := SplitGSO(t.readBuf[:rn], t.pendBufs, t.pendSz, 0)
			if overflowErr != nil {
				if t.rbTotal == 0 {
					t.rbErr = overflowErr
				}
				return true
			}
			t.pending = t.pending[:0]
			for i := range overflowN {
				t.pending = append(t.pending, t.pendBufs[i][:t.pendSz[i]])
			}
			t.pendIdx = 0
			t.rbTotal += t.drainPending(t.rbBufs[t.rbTotal:t.rbMaxOut], t.rbSizes[t.rbTotal:t.rbMaxOut], t.rbOffset)
			return true
		}
		if t.rbTotal == 0 {
			t.rbErr = splitErr
		}
		return true
	}
	return true
}

func (t *linuxTUN) Name() string   { return t.name }
func (t *linuxTUN) MTU() int       { return t.mtu }
func (t *linuxTUN) VNetHdr() bool  { return t.vnetHdr }
func (t *linuxTUN) BatchSize() int { return tunBatchSize }
func (t *linuxTUN) Close() error   { return t.file.Close() }

func (t *linuxTUN) Read(p []byte) (int, error) {
	if !t.vnetHdr {
		return t.file.Read(p)
	}
	var sz [1]int
	bufs := [][]byte{p}
	n, err := t.ReadBatch(bufs, sz[:], 0)
	if err != nil || n == 0 {
		return 0, err
	}
	return sz[0], nil
}

func (t *linuxTUN) Write(p []byte) (int, error) {
	if !t.vnetHdr {
		return t.file.Write(p)
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if VirtioNetHdrSize+len(p) > len(t.wrBuf) {
		return 0, errBadGSO
	}
	clear(t.wrBuf[:VirtioNetHdrSize])
	copy(t.wrBuf[VirtioNetHdrSize:], p)
	_, err := t.file.Write(t.wrBuf[:VirtioNetHdrSize+len(p)])
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *linuxTUN) drainPending(bufs [][]byte, sizes []int, offset int) int {
	n := 0
	for t.pendIdx < len(t.pending) && n < len(bufs) && n < len(sizes) {
		pkt := t.pending[t.pendIdx]
		if offset+len(pkt) <= len(bufs[n]) {
			copy(bufs[n][offset:], pkt)
			sizes[n] = len(pkt)
			n++
		}
		t.pendIdx++
	}
	if t.pendIdx >= len(t.pending) {
		t.pending = t.pending[:0]
		t.pendIdx = 0
	}
	return n
}

func (t *linuxTUN) ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error) {
	maxOut := min(len(bufs), len(sizes))
	if maxOut == 0 {
		return 0, nil
	}

	t.readMu.Lock()
	defer t.readMu.Unlock()

	if !t.vnetHdr {
		t.rbBufs = bufs
		t.rbSizes = sizes
		t.rbOffset = offset
		t.rbMaxOut = maxOut
		t.rbTotal = 0
		t.rbErr = nil
		readErr := t.rawConn.Read(t.rbNoVnetFn)
		total, callErr := t.rbTotal, t.rbErr
		t.rbBufs = nil
		t.rbSizes = nil
		if readErr != nil {
			return total, readErr
		}
		if callErr != nil {
			return total, callErr
		}
		return total, nil
	}

	if n := t.drainPending(bufs[:maxOut], sizes[:maxOut], offset); n > 0 {
		return n, nil
	}

	t.rbBufs = bufs
	t.rbSizes = sizes
	t.rbOffset = offset
	t.rbMaxOut = maxOut
	t.rbTotal = 0
	t.rbErr = nil
	readErr := t.rawConn.Read(t.rbVnetFn)
	total, callErr := t.rbTotal, t.rbErr
	t.rbBufs = nil
	t.rbSizes = nil
	if readErr != nil {
		return total, readErr
	}
	if callErr != nil {
		return total, callErr
	}
	return total, nil
}

func (t *linuxTUN) WriteBatch(bufs [][]byte, sizes []int, offset int) error {
	if !t.vnetHdr {
		var firstErr error
		for i := range sizes {
			if _, err := t.file.Write(bufs[i][offset : offset+sizes[i]]); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	if offset >= VirtioNetHdrSize {
		return t.gro.coalesceBatch(bufs, sizes, offset, t.writePktFn)
	}
	var firstErr error
	for i := range sizes {
		sz := sizes[i]
		if VirtioNetHdrSize+sz > len(t.wrBuf) {
			continue
		}
		clear(t.wrBuf[:VirtioNetHdrSize])
		copy(t.wrBuf[VirtioNetHdrSize:], bufs[i][offset:offset+sz])
		if _, err := t.file.Write(t.wrBuf[:VirtioNetHdrSize+sz]); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func findIPBin() string {
	for _, candidate := range []string{"/sbin/ip", "/usr/sbin/ip", "ip"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return p
		}
	}
	return "ip"
}

// ConfigureInterface sets MTU, assigns IP addresses, brings the TUN link up, and adds routes.
func ConfigureInterface(name string, mtu int, addrs []string, routes []string, table int) error {
	ipBin := findIPBin()
	run := func(args ...string) error {
		cmd := exec.Command(ipBin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip %v: %w (%s)", args, err, string(out))
		}
		return nil
	}
	if mtu > 0 {
		if err := run("link", "set", "dev", name, "mtu", strconv.Itoa(mtu)); err != nil {
			return err
		}
	}
	for _, addr := range addrs {
		var args []string
		if strings.Contains(addr, ":") {
			args = append(args, "-6")
		}
		args = append(args, "addr", "replace", addr, "dev", name)
		if err := run(args...); err != nil {
			return err
		}
	}
	if err := run("link", "set", "dev", name, "up"); err != nil {
		return err
	}
	for _, rt := range routes {
		var args []string
		if strings.Contains(rt, ":") {
			args = append(args, "-6")
		}
		args = append(args, "route", "replace", rt, "dev", name)
		if table > 0 {
			args = append(args, "table", strconv.Itoa(table))
		}
		if err := run(args...); err != nil {
			return err
		}
	}
	return nil
}
