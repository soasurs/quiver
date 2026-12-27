//go:build !linux

package transport

import "net"

// ListenUDP binds a standard UDP socket on non-Linux platforms (fwmark ignored).
func ListenUDP(addr string, fwmark int) (*net.UDPConn, error) {
	return ListenUDPWithBuf(addr, fwmark, 4*1024*1024)
}

// ListenUDPWithBuf binds a standard UDP socket with custom read/write buffers (fwmark ignored).
func ListenUDPWithBuf(addr string, _ int, bufSize int) (*net.UDPConn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	if bufSize > 0 {
		_ = conn.SetReadBuffer(bufSize)
		_ = conn.SetWriteBuffer(bufSize)
	}
	return conn, nil
}

// SetControlQoS is a no-op on non-Linux platforms.
func SetControlQoS(_ *net.UDPConn) {}
