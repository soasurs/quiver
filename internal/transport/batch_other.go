//go:build !linux

package transport

import (
	"net"
	"net/netip"
)

type rxBatchState struct{}
type txBatchState struct{}

type udpBatchConn struct {
	conn *net.UDPConn
}

func newUDPBatchConn(conn *net.UDPConn, _, _ bool) (*udpBatchConn, error) {
	return &udpBatchConn{conn: conn}, nil
}

func (b *udpBatchConn) UsesExternalRxBufs() bool { return false }

func (b *udpBatchConn) ReadBatch(_ *rxBatchState, bufs [][]byte, sizes []int, addrs []netip.AddrPort) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 || len(addrs) == 0 {
		return 0, nil
	}
	n, ap, err := b.conn.ReadFromUDPAddrPort(bufs[0])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	addrs[0] = normalizeAddrPort(ap)
	return 1, nil
}

func (b *udpBatchConn) WriteBatch(_ *txBatchState, pkts [][]byte, addrs []netip.AddrPort) error {
	count := min(len(pkts), len(addrs))
	var firstErr error
	for i := range count {
		if _, err := b.conn.WriteToUDPAddrPort(pkts[i], addrs[i]); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
