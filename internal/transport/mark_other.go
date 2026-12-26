//go:build !linux

package transport

import "net"

// ListenUDP binds a standard UDP socket on non-Linux platforms (fwmark ignored).
func ListenUDP(addr string, _ int) (*net.UDPConn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)
	return conn, nil
}

// SetControlQoS is a no-op on non-Linux platforms.
func SetControlQoS(_ *net.UDPConn) {}
