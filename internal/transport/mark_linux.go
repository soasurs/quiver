//go:build linux

package transport

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

const udpSocketBufSize = 4 * 1024 * 1024

// ListenUDP binds a UDP socket with optional Linux SO_MARK (fwmark) and default enlarged buffers.
func ListenUDP(addr string, fwmark int) (*net.UDPConn, error) {
	return ListenUDPWithBuf(addr, fwmark, udpSocketBufSize)
}

// ListenUDPWithBuf binds a UDP socket with optional Linux SO_MARK (fwmark) and custom SO_RCVBUF/SO_SNDBUF.
func ListenUDPWithBuf(addr string, fwmark int, bufSize int) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if fwmark != 0 {
					sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, fwmark)
					if sockErr != nil {
						return
					}
				}
				if bufSize > 0 {
					_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, bufSize)
					_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, bufSize)
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// SetControlQoS marks a UDP control-plane socket for strict interactive priority
// (Linux fq Band 0 via SO_PRIORITY=6 and DSCP CS6 via IP_TOS/IPV6_TCLASS=0xc0).
func SetControlQoS(conn *net.UDPConn) {
	if conn == nil {
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PRIORITY, 6)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, 0xc0)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, 0xc0)
	})
}
