package tun

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildIPv4TCPPacket(src, dst [4]byte, id uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	total := 20 + 20 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF
	pkt[8] = 64
	pkt[9] = 6 // TCP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:20]))

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 45000)
	binary.BigEndian.PutUint16(tcp[2:4], 5201)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50 // 20B TCP header
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 4096)
	copy(tcp[20:], payload)

	sum := pseudoHeaderSum(pkt, 6, uint32(20+len(payload)))
	sum = checksumUpdate(sum, tcp)
	binary.BigEndian.PutUint16(tcp[16:18], ^foldChecksum(sum))
	return pkt
}

func buildIPv6TCPPacket(src, dst [16]byte, seq, ack uint32, flags uint8, payload []byte) []byte {
	tcpLen := 20 + len(payload)
	pkt := make([]byte, 40+tcpLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(tcpLen))
	pkt[6] = 6
	pkt[7] = 64
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])

	tcp := pkt[40:]
	binary.BigEndian.PutUint16(tcp[0:2], 45000)
	binary.BigEndian.PutUint16(tcp[2:4], 5201)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 4096)
	copy(tcp[20:], payload)

	sum := pseudoHeaderSum(pkt, 6, uint32(tcpLen))
	sum = checksumUpdate(sum, tcp)
	binary.BigEndian.PutUint16(tcp[16:18], ^foldChecksum(sum))
	return pkt
}

func buildIPv4UDPPacket(src, dst [4]byte, payload []byte) []byte {
	udpLen := 8 + len(payload)
	total := 20 + udpLen
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:20]))

	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], 40000)
	binary.BigEndian.PutUint16(udp[2:4], 5201)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	sum := pseudoHeaderSum(pkt, 17, uint32(udpLen))
	sum = checksumUpdate(sum, udp)
	csum := ^foldChecksum(sum)
	if csum == 0 {
		csum = 0xFFFF
	}
	binary.BigEndian.PutUint16(udp[6:8], csum)
	return pkt
}

func verifyL4Checksum(t *testing.T, pkt []byte, proto uint8, ipHdrLen int) {
	t.Helper()
	l4 := pkt[ipHdrLen:]
	sum := pseudoHeaderSum(pkt, proto, uint32(len(l4)))
	sum = checksumUpdate(sum, l4)
	if got := foldChecksum(sum); got != 0xFFFF {
		t.Fatalf("invalid L4 checksum for proto=%d: folded sum=%#x (want 0xffff)", proto, got)
	}
}

func TestSplitGSOAndChecksums(t *testing.T) {
	outBufs := make([][]byte, 16)
	for i := range outBufs {
		outBufs[i] = make([]byte, 2048)
	}
	outSizes := make([]int, 16)
	const off = 20

	// 1. GSO_NONE with NEEDS_CSUM (IPv4 UDP).
	{
		payload := bytes.Repeat([]byte{0x5A}, 200)
		full := buildIPv4UDPPacket([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, payload)
		raw := make([]byte, VirtioNetHdrSize+len(full))
		raw[0] = virtioNetHdrFNeedsCsum
		raw[1] = virtioNetHdrGSONone
		binary.LittleEndian.PutUint16(raw[6:8], 20)
		binary.LittleEndian.PutUint16(raw[8:10], 6)
		copy(raw[VirtioNetHdrSize:], full)
		// Replace UDP checksum with partial pseudo-header sum (un-inverted).
		binary.BigEndian.PutUint16(raw[VirtioNetHdrSize+26:VirtioNetHdrSize+28], foldChecksum(pseudoHeaderSum(full, 17, uint32(8+len(payload)))))

		n, err := SplitGSO(raw, outBufs, outSizes, off)
		if err != nil || n != 1 {
			t.Fatalf("SplitGSO UDP GSO_NONE: n=%d err=%v", n, err)
		}
		got := outBufs[0][off : off+outSizes[0]]
		if !bytes.Equal(got, full) {
			t.Fatalf("UDP GSO_NONE checksum mismatch: got %x want %x", got[26:28], full[26:28])
		}
	}

	// 2. GSO_TCPV4 into 3 segments (2x1000 + 1x500), verifying flags, seq, IP ID, and checksums.
	{
		payload := make([]byte, 2500)
		for i := range payload {
			payload[i] = byte(i % 251)
		}
		ip := buildIPv4TCPPacket([4]byte{10, 200, 1, 1}, [4]byte{10, 200, 2, 1}, 100, 5000, 99, tcpFlagACK|tcpFlagPSH|tcpFlagCWR, payload)
		raw := make([]byte, VirtioNetHdrSize+len(ip))
		raw[0] = virtioNetHdrFNeedsCsum
		raw[1] = virtioNetHdrGSOTCPV4
		binary.LittleEndian.PutUint16(raw[2:4], 40)
		binary.LittleEndian.PutUint16(raw[4:6], 1000)
		binary.LittleEndian.PutUint16(raw[6:8], 20)
		binary.LittleEndian.PutUint16(raw[8:10], 16)
		copy(raw[VirtioNetHdrSize:], ip)

		n, err := SplitGSO(raw, outBufs, outSizes, off)
		if err != nil || n != 3 {
			t.Fatalf("SplitGSO TCPV4: n=%d err=%v", n, err)
		}
		wantLens := []int{1040, 1040, 540}
		wantSeqs := []uint32{5000, 6000, 7000}
		wantFlags := []uint8{tcpFlagACK | tcpFlagCWR, tcpFlagACK, tcpFlagACK | tcpFlagPSH}
		for k := range 3 {
			seg := outBufs[k][off : off+outSizes[k]]
			if outSizes[k] != wantLens[k] {
				t.Fatalf("seg %d len=%d want %d", k, outSizes[k], wantLens[k])
			}
			if gotID := binary.BigEndian.Uint16(seg[4:6]); gotID != uint16(100+k) {
				t.Fatalf("seg %d id=%d want %d", k, gotID, 100+k)
			}
			if gotIPSum := foldChecksum(checksumUpdate(0, seg[:20])); gotIPSum != 0xFFFF {
				t.Fatalf("seg %d invalid IPv4 header csum=%#x", k, gotIPSum)
			}
			if gotSeq := binary.BigEndian.Uint32(seg[24:28]); gotSeq != wantSeqs[k] {
				t.Fatalf("seg %d seq=%d want %d", k, gotSeq, wantSeqs[k])
			}
			if seg[33] != wantFlags[k] {
				t.Fatalf("seg %d flags=%#x want %#x", k, seg[33], wantFlags[k])
			}
			verifyL4Checksum(t, seg, 6, 20)
		}
	}

	// 3. GSO_TCPV6 into 2 segments.
	{
		var src, dst [16]byte
		src[0], src[15] = 0xfd, 1
		dst[0], dst[15] = 0xfd, 2
		payload := bytes.Repeat([]byte{0xAB}, 1500)
		ip := buildIPv6TCPPacket(src, dst, 1000, 77, tcpFlagACK|tcpFlagFIN, payload)
		raw := make([]byte, VirtioNetHdrSize+len(ip))
		raw[0] = virtioNetHdrFNeedsCsum
		raw[1] = virtioNetHdrGSOTCPV6
		binary.LittleEndian.PutUint16(raw[4:6], 1000)
		copy(raw[VirtioNetHdrSize:], ip)

		n, err := SplitGSO(raw, outBufs, outSizes, off)
		if err != nil || n != 2 {
			t.Fatalf("SplitGSO TCPV6: n=%d err=%v", n, err)
		}
		if outBufs[0][off+53] != tcpFlagACK || outBufs[1][off+53] != (tcpFlagACK|tcpFlagFIN) {
			t.Fatalf("unexpected v6 flags: seg0=%#x seg1=%#x", outBufs[0][off+53], outBufs[1][off+53])
		}
		verifyL4Checksum(t, outBufs[0][off:off+outSizes[0]], 6, 40)
		verifyL4Checksum(t, outBufs[1][off:off+outSizes[1]], 6, 40)
	}

	// 4. GSO_UDP_L4 into 3 segments.
	{
		payload := bytes.Repeat([]byte{0x33}, 2500)
		ip := buildIPv4UDPPacket([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, payload)
		raw := make([]byte, VirtioNetHdrSize+len(ip))
		raw[0] = virtioNetHdrFNeedsCsum
		raw[1] = virtioNetHdrGSOUDPL4
		binary.LittleEndian.PutUint16(raw[4:6], 1200)
		copy(raw[VirtioNetHdrSize:], ip)

		n, err := SplitGSO(raw, outBufs, outSizes, off)
		if err != nil || n != 3 {
			t.Fatalf("SplitGSO UDP_L4: n=%d err=%v", n, err)
		}
		wantUDPLens := []uint16{1208, 1208, 108}
		for k := range 3 {
			seg := outBufs[k][off : off+outSizes[k]]
			if got := binary.BigEndian.Uint16(seg[24:26]); got != wantUDPLens[k] {
				t.Fatalf("udp seg %d len=%d want %d", k, got, wantUDPLens[k])
			}
			verifyL4Checksum(t, seg, 17, 20)
		}
	}
}

func TestTCPGROCoalescerRoundTrip(t *testing.T) {
	const off = 20
	src := [4]byte{10, 200, 1, 1}
	dst := [4]byte{10, 200, 2, 1}
	p1 := bytes.Repeat([]byte{0x11}, 1200)
	p2 := bytes.Repeat([]byte{0x22}, 1200)
	p3 := bytes.Repeat([]byte{0x33}, 600) // tail packet flushes run
	ackOnly := buildIPv4TCPPacket(src, dst, 13, 4000, 99, tcpFlagACK, nil)

	segs := [][]byte{
		buildIPv4TCPPacket(src, dst, 10, 1000, 99, tcpFlagACK, p1),
		buildIPv4TCPPacket(src, dst, 11, 2200, 99, tcpFlagACK, p2),
		buildIPv4TCPPacket(src, dst, 12, 3400, 99, tcpFlagACK|tcpFlagPSH, p3),
		ackOnly,
	}

	bufs := make([][]byte, len(segs))
	sizes := make([]int, len(segs))
	for i, s := range segs {
		bufs[i] = make([]byte, off+len(s))
		copy(bufs[i][off:], s)
		sizes[i] = len(s)
	}

	var coalescer tcpGROCoalescer
	var emitted [][]byte
	if err := coalescer.coalesceBatch(bufs, sizes, off, func(pkt []byte) error {
		emitted = append(emitted, bytes.Clone(pkt))
		return nil
	}); err != nil {
		t.Fatalf("coalesceBatch: %v", err)
	}

	if len(emitted) != 2 {
		t.Fatalf("expected 2 emitted packets (1 GRO super + 1 pure ACK), got %d", len(emitted))
	}
	super := emitted[0]
	if super[0] != virtioNetHdrFNeedsCsum || super[1] != virtioNetHdrGSOTCPV4 {
		t.Fatalf("unexpected super virtio_net_hdr: %x", super[:10])
	}
	if gsoSz := binary.LittleEndian.Uint16(super[4:6]); gsoSz != 1200 {
		t.Fatalf("unexpected gso_size=%d want 1200", gsoSz)
	}
	// Verify pseudo-header partial checksum (length 0, un-inverted).
	wantPSum := foldChecksum(pseudoHeaderSum(super[VirtioNetHdrSize:], 6, 0))
	if gotPSum := binary.BigEndian.Uint16(super[VirtioNetHdrSize+36 : VirtioNetHdrSize+38]); gotPSum != wantPSum {
		t.Fatalf("super partial csum=%#x want %#x", gotPSum, wantPSum)
	}

	// Feed the coalesced super-packet back into SplitGSO and verify exact segment reconstruction.
	outBufs := make([][]byte, 8)
	for i := range outBufs {
		outBufs[i] = make([]byte, 2048)
	}
	outSizes := make([]int, 8)
	n, err := SplitGSO(super, outBufs, outSizes, off)
	if err != nil || n != 3 {
		t.Fatalf("round-trip SplitGSO: n=%d err=%v", n, err)
	}
	for k := range 3 {
		got := outBufs[k][off : off+outSizes[k]]
		if !bytes.Equal(got, segs[k]) {
			t.Fatalf("segment %d round-trip mismatch\ngot:  %x\nwant: %x", k, got[:40], segs[k][:40])
		}
	}
	// Second emitted packet must be the exact pure ACK with zeroed virtio_net_hdr.
	if !bytes.Equal(emitted[1][:VirtioNetHdrSize], make([]byte, VirtioNetHdrSize)) {
		t.Fatalf("expected zeroed virtio_net_hdr for pure ACK")
	}
	if !bytes.Equal(emitted[1][VirtioNetHdrSize:], ackOnly) {
		t.Fatalf("pure ACK bytes mutated")
	}
}
