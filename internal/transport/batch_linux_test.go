//go:build linux

package transport

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestUDPBatchConnGSOAndGROLoopback(t *testing.T) {
	testCase := func(t *testing.T, listenAddr string) {
		t.Helper()
		rxConn, err := ListenUDP(listenAddr, 0)
		if err != nil {
			t.Skipf("listen %s unavailable: %v", listenAddr, err)
		}
		defer rxConn.Close()
		txConn, err := ListenUDP(listenAddr, 0)
		if err != nil {
			t.Fatalf("listen tx %s: %v", listenAddr, err)
		}
		defer txConn.Close()

		rxBatch, err := newUDPBatchConn(rxConn, false, true)
		if err != nil {
			t.Fatalf("newUDPBatchConn rx: %v", err)
		}
		txBatch, err := newUDPBatchConn(txConn, true, false)
		if err != nil {
			t.Fatalf("newUDPBatchConn tx: %v", err)
		}
		t.Logf("addr=%s ipv4Only=%v udpGRO=%v udpGSO=%v", listenAddr, rxBatch.ipv4Only, rxBatch.udpGRO, txBatch.udpGSO)

		dst := normalizeAddrPort(rxConn.LocalAddr().(*net.UDPAddr).AddrPort())

		// 1. Send 32-packet GSO-eligible run (31 x 1300B + 1 x 400B tail).
		const total = 32
		sent := make([][]byte, total)
		addrs := make([]netip.AddrPort, total)
		for i := range total {
			sz := 1300
			if i == total-1 {
				sz = 400
			}
			b := make([]byte, sz)
			binary.BigEndian.PutUint32(b[0:4], uint32(i+1))
			for j := 4; j < sz; j++ {
				b[j] = byte((i*31 + j) & 0xFF)
			}
			sent[i] = b
			addrs[i] = dst
		}

		var txState txBatchState
		if err := txBatch.WriteBatch(&txState, sent, addrs); err != nil {
			t.Fatalf("WriteBatch GSO run: %v", err)
		}

		_ = rxConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var rxState rxBatchState
		var rxBufs [MaxBatchSize][]byte
		if !rxBatch.UsesExternalRxBufs() {
			for i := range rxBufs {
				rxBufs[i] = make([]byte, 2048)
			}
		}
		var rxSizes [MaxBatchSize]int
		var rxAddrs [MaxBatchSize]netip.AddrPort

		got := make([][]byte, 0, total)
		deadline := time.Now().Add(2 * time.Second)
		for len(got) < total && time.Now().Before(deadline) {
			n, err := rxBatch.ReadBatch(&rxState, rxBufs[:], rxSizes[:], rxAddrs[:])
			if err != nil {
				t.Fatalf("ReadBatch: %v", err)
			}
			for i := range n {
				got = append(got, bytes.Clone(rxBufs[i][:rxSizes[i]]))
			}
		}
		if len(got) != total {
			t.Fatalf("received %d/%d packets", len(got), total)
		}
		for i := range total {
			if !bytes.Equal(got[i], sent[i]) {
				t.Fatalf("packet %d mismatch: got len=%d want len=%d", i, len(got[i]), len(sent[i]))
			}
		}

		// 2. Mixed-size batch (interleaved singletons + GSO run) preserving exact order.
		mixedSizes := []int{100, 900, 900, 900, 200, 1200, 1200, 50}
		mixed := make([][]byte, len(mixedSizes))
		mixedAddrs := make([]netip.AddrPort, len(mixedSizes))
		for i, sz := range mixedSizes {
			b := make([]byte, sz)
			binary.BigEndian.PutUint32(b[0:4], uint32(100+i))
			mixed[i] = b
			mixedAddrs[i] = dst
		}
		if err := txBatch.WriteBatch(&txState, mixed, mixedAddrs); err != nil {
			t.Fatalf("WriteBatch mixed: %v", err)
		}
		got = got[:0]
		deadline = time.Now().Add(2 * time.Second)
		for len(got) < len(mixed) && time.Now().Before(deadline) {
			n, err := rxBatch.ReadBatch(&rxState, rxBufs[:], rxSizes[:], rxAddrs[:])
			if err != nil {
				t.Fatalf("ReadBatch mixed: %v", err)
			}
			for i := range n {
				got = append(got, bytes.Clone(rxBufs[i][:rxSizes[i]]))
			}
		}
		if len(got) != len(mixed) {
			t.Fatalf("mixed received %d/%d packets", len(got), len(mixed))
		}
		for i := range mixed {
			if !bytes.Equal(got[i], mixed[i]) {
				t.Fatalf("mixed packet %d mismatch: got len=%d want len=%d", i, len(got[i]), len(mixed[i]))
			}
		}
	}

	t.Run("ipv4", func(t *testing.T) { testCase(t, "127.0.0.1:0") })
	t.Run("ipv6_dual", func(t *testing.T) { testCase(t, "[::1]:0") })
}
