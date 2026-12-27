package tun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/bits"
	"net/netip"
)

const (
	// VirtioNetHdrSize is the size of struct virtio_net_hdr (without mrg_rxbuf num_buffers).
	VirtioNetHdrSize = 10

	virtioNetHdrFNeedsCsum = 1

	virtioNetHdrGSONone  = 0
	virtioNetHdrGSOTCPV4 = 1
	virtioNetHdrGSOTCPV6 = 4
	virtioNetHdrGSOUDPL4 = 5
	virtioNetHdrGSOECN   = 0x80

	tcpFlagFIN = 0x01
	tcpFlagPSH = 0x08
	tcpFlagACK = 0x10
	tcpFlagCWR = 0x80
	// Disallowed flags for TCP GRO coalescing: SYN(0x02) | RST(0x04) | URG(0x20) | ECE(0x40) | CWR(0x80).
	tcpFlagsNoCoalesce = 0xE6

	maxGROPacketSize = 65535
)

var (
	errShortVNetHdr = errors.New("tun: packet shorter than virtio_net_hdr")
	errBadGSO       = errors.New("tun: invalid GSO packet")
	errBatchSmall   = errors.New("tun: GSO segment count exceeds output batch capacity")
)

var nativeLittleEndian = binary.NativeEndian.Uint16([]byte{1, 0}) == 1

func checksumUpdate(sum uint32, b []byte) uint32 {
	var sum64, carry uint64
	i := 0
	n := len(b)
	for ; i+32 <= n; i += 32 {
		sum64, carry = bits.Add64(sum64, binary.NativeEndian.Uint64(b[i:i+8]), carry)
		sum64, carry = bits.Add64(sum64, binary.NativeEndian.Uint64(b[i+8:i+16]), carry)
		sum64, carry = bits.Add64(sum64, binary.NativeEndian.Uint64(b[i+16:i+24]), carry)
		sum64, carry = bits.Add64(sum64, binary.NativeEndian.Uint64(b[i+24:i+32]), carry)
	}
	for ; i+8 <= n; i += 8 {
		sum64, carry = bits.Add64(sum64, binary.NativeEndian.Uint64(b[i:i+8]), carry)
	}
	for ; i+4 <= n; i += 4 {
		sum64, carry = bits.Add64(sum64, uint64(binary.NativeEndian.Uint32(b[i:i+4])), carry)
	}
	for ; i+2 <= n; i += 2 {
		sum64, carry = bits.Add64(sum64, uint64(binary.NativeEndian.Uint16(b[i:i+2])), carry)
	}
	if i < n {
		if nativeLittleEndian {
			sum64, carry = bits.Add64(sum64, uint64(b[i]), carry)
		} else {
			sum64, carry = bits.Add64(sum64, uint64(b[i])<<8, carry)
		}
	}
	sum64, carry = bits.Add64(sum64, carry, 0)
	sum64 += carry
	sum64 = (sum64 & 0xFFFFFFFF) + (sum64 >> 32)
	sum64 = (sum64 & 0xFFFFFFFF) + (sum64 >> 32)
	sum64 = (sum64 & 0xFFFF) + (sum64 >> 16)
	sum64 = (sum64 & 0xFFFF) + (sum64 >> 16)
	s16 := uint16(sum64)
	if nativeLittleEndian {
		s16 = bits.RotateLeft16(s16, 8)
	}
	return sum + uint32(s16)
}

func foldChecksum(sum uint32) uint16 {
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return uint16(sum)
}

func ipv4HeaderChecksum(hdr []byte) uint16 {
	sum := checksumUpdate(0, hdr[:10])
	sum = checksumUpdate(sum, hdr[12:])
	return ^foldChecksum(sum)
}

func pseudoHeaderSum(ipPkt []byte, proto uint8, l4Len uint32) uint32 {
	var sum uint32
	switch ipPkt[0] >> 4 {
	case 4:
		sum = checksumUpdate(sum, ipPkt[12:20])
	case 6:
		sum = checksumUpdate(sum, ipPkt[8:40])
	}
	sum += uint32(proto)
	sum += (l4Len >> 16) + (l4Len & 0xFFFF)
	return sum
}

func completePartialChecksum(pkt []byte, csumStart, csumOffset uint16) {
	start := int(csumStart)
	pos := start + int(csumOffset)
	if start >= len(pkt) || pos+2 > len(pkt) {
		return
	}
	// Linux stores the un-inverted pseudo-header sum at pos; summing pkt[start:] includes it.
	sum := checksumUpdate(0, pkt[start:])
	csum := ^foldChecksum(sum)
	if csumOffset == 6 && csum == 0 {
		// RFC 768: UDP checksum 0 is transmitted as 0xFFFF.
		csum = 0xFFFF
	}
	binary.BigEndian.PutUint16(pkt[pos:pos+2], csum)
}

// SplitGSO decodes a virtio_net_hdr-prefixed packet in raw and writes 1 or more
// MTU-sized IP packets into outBufs[k][offset:], setting outSizes[k].
func SplitGSO(raw []byte, outBufs [][]byte, outSizes []int, offset int) (int, error) {
	if len(raw) < VirtioNetHdrSize+20 {
		return 0, errShortVNetHdr
	}
	flags := raw[0]
	gsoType := raw[1] &^ virtioNetHdrGSOECN
	gsoSize := int(binary.LittleEndian.Uint16(raw[4:6]))
	csumStart := binary.LittleEndian.Uint16(raw[6:8])
	csumOffset := binary.LittleEndian.Uint16(raw[8:10])
	ip := raw[VirtioNetHdrSize:]

	if gsoType == virtioNetHdrGSONone || gsoSize == 0 {
		if len(outBufs) == 0 || len(outSizes) == 0 {
			return 0, errBatchSmall
		}
		if offset+len(ip) > len(outBufs[0]) {
			return 0, errBadGSO
		}
		dst := outBufs[0][offset : offset+len(ip)]
		copy(dst, ip)
		if flags&virtioNetHdrFNeedsCsum != 0 {
			completePartialChecksum(dst, csumStart, csumOffset)
		}
		outSizes[0] = len(ip)
		return 1, nil
	}

	ver := ip[0] >> 4
	var ipHdrLen int
	var isV4 bool
	switch ver {
	case 4:
		ipHdrLen = int(ip[0]&0x0F) * 4
		if ipHdrLen < 20 || len(ip) < ipHdrLen {
			return 0, errBadGSO
		}
		totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
		if totalLen >= ipHdrLen && totalLen < len(ip) {
			ip = ip[:totalLen]
		}
		isV4 = true
	case 6:
		ipHdrLen = 40
		if len(ip) < ipHdrLen {
			return 0, errBadGSO
		}
		payLen := int(binary.BigEndian.Uint16(ip[4:6]))
		if payLen > 0 && ipHdrLen+payLen < len(ip) {
			ip = ip[:ipHdrLen+payLen]
		}
	default:
		return 0, errBadGSO
	}

	switch gsoType {
	case virtioNetHdrGSOTCPV4, virtioNetHdrGSOTCPV6:
		if (gsoType == virtioNetHdrGSOTCPV4) != isV4 {
			return 0, errBadGSO
		}
		if len(ip) < ipHdrLen+20 {
			return 0, errBadGSO
		}
		tcpHdrLen := int(ip[ipHdrLen+12]>>4) * 4
		hdrLen := ipHdrLen + tcpHdrLen
		if tcpHdrLen < 20 || len(ip) < hdrLen {
			return 0, errBadGSO
		}
		payload := ip[hdrLen:]
		numSegs := (len(payload) + gsoSize - 1) / gsoSize
		if numSegs == 0 {
			numSegs = 1
		}
		if numSegs > len(outBufs) || numSegs > len(outSizes) {
			return 0, errBatchSmall
		}

		baseID := uint16(0)
		if isV4 {
			baseID = binary.BigEndian.Uint16(ip[4:6])
		}
		baseSeq := binary.BigEndian.Uint32(ip[ipHdrLen+4 : ipHdrLen+8])
		baseFlags := ip[ipHdrLen+13]

		for k := range numSegs {
			pStart := k * gsoSize
			pEnd := min(pStart+gsoSize, len(payload))
			segPayLen := pEnd - pStart
			segLen := hdrLen + segPayLen
			if offset+segLen > len(outBufs[k]) {
				return 0, errBadGSO
			}
			seg := outBufs[k][offset : offset+segLen]
			copy(seg[:hdrLen], ip[:hdrLen])
			copy(seg[hdrLen:], payload[pStart:pEnd])

			if isV4 {
				binary.BigEndian.PutUint16(seg[2:4], uint16(segLen))
				binary.BigEndian.PutUint16(seg[4:6], baseID+uint16(k))
				seg[10], seg[11] = 0, 0
				binary.BigEndian.PutUint16(seg[10:12], ipv4HeaderChecksum(seg[:ipHdrLen]))
			} else {
				binary.BigEndian.PutUint16(seg[4:6], uint16(tcpHdrLen+segPayLen))
			}

			binary.BigEndian.PutUint32(seg[ipHdrLen+4:ipHdrLen+8], baseSeq+uint32(pStart))
			segFlags := baseFlags
			if k < numSegs-1 {
				segFlags &^= tcpFlagFIN | tcpFlagPSH
			}
			if k > 0 {
				segFlags &^= tcpFlagCWR
			}
			seg[ipHdrLen+13] = segFlags
			seg[ipHdrLen+16], seg[ipHdrLen+17] = 0, 0
			sum := pseudoHeaderSum(seg, 6, uint32(tcpHdrLen+segPayLen))
			sum = checksumUpdate(sum, seg[ipHdrLen:])
			binary.BigEndian.PutUint16(seg[ipHdrLen+16:ipHdrLen+18], ^foldChecksum(sum))
			outSizes[k] = segLen
		}
		return numSegs, nil

	case virtioNetHdrGSOUDPL4:
		hdrLen := ipHdrLen + 8
		if len(ip) < hdrLen {
			return 0, errBadGSO
		}
		payload := ip[hdrLen:]
		numSegs := (len(payload) + gsoSize - 1) / gsoSize
		if numSegs == 0 {
			numSegs = 1
		}
		if numSegs > len(outBufs) || numSegs > len(outSizes) {
			return 0, errBatchSmall
		}

		baseID := uint16(0)
		if isV4 {
			baseID = binary.BigEndian.Uint16(ip[4:6])
		}
		for k := range numSegs {
			pStart := k * gsoSize
			pEnd := min(pStart+gsoSize, len(payload))
			segPayLen := pEnd - pStart
			segLen := hdrLen + segPayLen
			udpLen := 8 + segPayLen
			if offset+segLen > len(outBufs[k]) {
				return 0, errBadGSO
			}
			seg := outBufs[k][offset : offset+segLen]
			copy(seg[:hdrLen], ip[:hdrLen])
			copy(seg[hdrLen:], payload[pStart:pEnd])

			if isV4 {
				binary.BigEndian.PutUint16(seg[2:4], uint16(segLen))
				binary.BigEndian.PutUint16(seg[4:6], baseID+uint16(k))
				seg[10], seg[11] = 0, 0
				binary.BigEndian.PutUint16(seg[10:12], ipv4HeaderChecksum(seg[:ipHdrLen]))
			} else {
				binary.BigEndian.PutUint16(seg[4:6], uint16(udpLen))
			}

			binary.BigEndian.PutUint16(seg[ipHdrLen+4:ipHdrLen+6], uint16(udpLen))
			seg[ipHdrLen+6], seg[ipHdrLen+7] = 0, 0
			sum := pseudoHeaderSum(seg, 17, uint32(udpLen))
			sum = checksumUpdate(sum, seg[ipHdrLen:])
			csum := ^foldChecksum(sum)
			if csum == 0 {
				csum = 0xFFFF
			}
			binary.BigEndian.PutUint16(seg[ipHdrLen+6:ipHdrLen+8], csum)
			outSizes[k] = segLen
		}
		return numSegs, nil

	default:
		// Fallback: treat as single packet.
		if len(outBufs) == 0 || offset+len(ip) > len(outBufs[0]) {
			return 0, errBadGSO
		}
		dst := outBufs[0][offset : offset+len(ip)]
		copy(dst, ip)
		if flags&virtioNetHdrFNeedsCsum != 0 {
			completePartialChecksum(dst, csumStart, csumOffset)
		}
		outSizes[0] = len(ip)
		return 1, nil
	}
}

// Software TCP GRO coalescer for WriteBatch.

type tcpFlowKey struct {
	src     netip.Addr
	dst     netip.Addr
	srcPort uint16
	dstPort uint16
}

type tcpMeta struct {
	key        tcpFlowKey
	isV4       bool
	ipHdrLen   int
	tcpHdrLen  int
	payOff     int
	payLen     int
	tosOrTC    uint8
	ttlOrHop   uint8
	df         bool
	ipv4ID     uint16
	seq        uint32
	ack        uint32
	window     uint16
	flags      uint8
}

func parseCoalesceableTCP(ip []byte) (tcpMeta, bool) {
	if len(ip) < 40 {
		return tcpMeta{}, false
	}
	var m tcpMeta
	switch ip[0] >> 4 {
	case 4:
		ihl := int(ip[0]&0x0F) * 4
		if ihl != 20 || ip[9] != 6 {
			return tcpMeta{}, false
		}
		// Reject fragmented IPv4 packets (MF flag or non-zero fragment offset).
		frag := binary.BigEndian.Uint16(ip[6:8])
		if frag&0x3FFF != 0 {
			return tcpMeta{}, false
		}
		totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
		if totalLen < 40 || totalLen > len(ip) {
			return tcpMeta{}, false
		}
		m.isV4 = true
		m.ipHdrLen = 20
		m.tosOrTC = ip[1]
		m.ttlOrHop = ip[8]
		m.df = (frag & 0x4000) != 0
		m.ipv4ID = binary.BigEndian.Uint16(ip[4:6])
		m.key.src = netip.AddrFrom4([4]byte(ip[12:16]))
		m.key.dst = netip.AddrFrom4([4]byte(ip[16:20]))
		ip = ip[:totalLen]
	case 6:
		if len(ip) < 60 || ip[6] != 6 {
			return tcpMeta{}, false
		}
		payLen := int(binary.BigEndian.Uint16(ip[4:6]))
		if payLen < 20 || 40+payLen > len(ip) {
			return tcpMeta{}, false
		}
		m.isV4 = false
		m.ipHdrLen = 40
		m.tosOrTC = ((ip[0] & 0x0F) << 4) | (ip[1] >> 4)
		m.ttlOrHop = ip[7]
		m.key.src = netip.AddrFrom16([16]byte(ip[8:24]))
		m.key.dst = netip.AddrFrom16([16]byte(ip[24:40]))
		ip = ip[:40+payLen]
	default:
		return tcpMeta{}, false
	}

	tcp := ip[m.ipHdrLen:]
	if len(tcp) < 20 {
		return tcpMeta{}, false
	}
	tcpHdrLen := int(tcp[12]>>4) * 4
	if tcpHdrLen < 20 || tcpHdrLen > len(tcp) {
		return tcpMeta{}, false
	}
	payLen := len(tcp) - tcpHdrLen
	if payLen <= 0 {
		return tcpMeta{}, false
	}
	flags := tcp[13]
	if flags&tcpFlagACK == 0 || flags&tcpFlagsNoCoalesce != 0 {
		return tcpMeta{}, false
	}
	m.tcpHdrLen = tcpHdrLen
	m.payOff = m.ipHdrLen + tcpHdrLen
	m.payLen = payLen
	m.key.srcPort = binary.BigEndian.Uint16(tcp[0:2])
	m.key.dstPort = binary.BigEndian.Uint16(tcp[2:4])
	m.seq = binary.BigEndian.Uint32(tcp[4:8])
	m.ack = binary.BigEndian.Uint32(tcp[8:12])
	m.window = binary.BigEndian.Uint16(tcp[14:16])
	m.flags = flags
	return m, true
}

func parseTCPFlowKeyOnly(ip []byte) (tcpFlowKey, bool) {
	if len(ip) < 40 {
		return tcpFlowKey{}, false
	}
	switch ip[0] >> 4 {
	case 4:
		ihl := int(ip[0]&0x0F) * 4
		if ihl < 20 || len(ip) < ihl+4 || ip[9] != 6 {
			return tcpFlowKey{}, false
		}
		return tcpFlowKey{
			src:     netip.AddrFrom4([4]byte(ip[12:16])),
			dst:     netip.AddrFrom4([4]byte(ip[16:20])),
			srcPort: binary.BigEndian.Uint16(ip[ihl : ihl+2]),
			dstPort: binary.BigEndian.Uint16(ip[ihl+2 : ihl+4]),
		}, true
	case 6:
		if len(ip) < 44 || ip[6] != 6 {
			return tcpFlowKey{}, false
		}
		return tcpFlowKey{
			src:     netip.AddrFrom16([16]byte(ip[8:24])),
			dst:     netip.AddrFrom16([16]byte(ip[24:40])),
			srcPort: binary.BigEndian.Uint16(ip[40:42]),
			dstPort: binary.BigEndian.Uint16(ip[42:44]),
		}, true
	default:
		return tcpFlowKey{}, false
	}
}

type groFlow struct {
	active    bool
	meta      tcpMeta
	gsoSize   int
	nextSeq   uint32
	lastID    uint16
	segCount  int
	totalLen  int // IP header + TCP header + coalesced payload length (excluding virtio_net_hdr)
	firstBuf  []byte
	firstOff  int
	firstSize int
	buf       [VirtioNetHdrSize + maxGROPacketSize]byte
}

const maxUDPGROSegments = 64

type udpMeta struct {
	key      tcpFlowKey
	isV4     bool
	ipHdrLen int
	payOff   int
	payLen   int
	tosOrTC  uint8
	ttlOrHop uint8
	df       bool
}

func parseCoalesceableUDP(ip []byte) (udpMeta, bool) {
	if len(ip) < 28 {
		return udpMeta{}, false
	}
	var m udpMeta
	switch ip[0] >> 4 {
	case 4:
		ihl := int(ip[0]&0x0F) * 4
		if ihl != 20 || ip[9] != 17 {
			return udpMeta{}, false
		}
		frag := binary.BigEndian.Uint16(ip[6:8])
		if frag&0x3FFF != 0 {
			return udpMeta{}, false
		}
		totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
		if totalLen < 28 || totalLen > len(ip) {
			return udpMeta{}, false
		}
		udpLen := int(binary.BigEndian.Uint16(ip[24:26]))
		if udpLen != totalLen-20 || udpLen <= 8 {
			return udpMeta{}, false
		}
		// Skip IPv4 UDP packets with checksum disabled (0x0000).
		if ip[26] == 0 && ip[27] == 0 {
			return udpMeta{}, false
		}
		m.isV4 = true
		m.ipHdrLen = 20
		m.payOff = 28
		m.payLen = udpLen - 8
		m.tosOrTC = ip[1]
		m.ttlOrHop = ip[8]
		m.df = (frag & 0x4000) != 0
		m.key.src = netip.AddrFrom4([4]byte(ip[12:16]))
		m.key.dst = netip.AddrFrom4([4]byte(ip[16:20]))
		m.key.srcPort = binary.BigEndian.Uint16(ip[20:22])
		m.key.dstPort = binary.BigEndian.Uint16(ip[22:24])
	case 6:
		if len(ip) < 48 || ip[6] != 17 {
			return udpMeta{}, false
		}
		payLen6 := int(binary.BigEndian.Uint16(ip[4:6]))
		if payLen6 < 8 || 40+payLen6 > len(ip) {
			return udpMeta{}, false
		}
		udpLen := int(binary.BigEndian.Uint16(ip[44:46]))
		if udpLen != payLen6 || udpLen <= 8 {
			return udpMeta{}, false
		}
		// RFC 8200: IPv6 UDP checksum 0 is invalid (unless tunneling exception).
		if ip[46] == 0 && ip[47] == 0 {
			return udpMeta{}, false
		}
		m.isV4 = false
		m.ipHdrLen = 40
		m.payOff = 48
		m.payLen = udpLen - 8
		m.tosOrTC = ((ip[0] & 0x0F) << 4) | (ip[1] >> 4)
		m.ttlOrHop = ip[7]
		m.key.src = netip.AddrFrom16([16]byte(ip[8:24]))
		m.key.dst = netip.AddrFrom16([16]byte(ip[24:40]))
		m.key.srcPort = binary.BigEndian.Uint16(ip[40:42])
		m.key.dstPort = binary.BigEndian.Uint16(ip[42:44])
	default:
		return udpMeta{}, false
	}
	return m, true
}

func parseUDPFlowKeyOnly(ip []byte) (tcpFlowKey, bool) {
	if len(ip) < 24 {
		return tcpFlowKey{}, false
	}
	switch ip[0] >> 4 {
	case 4:
		ihl := int(ip[0]&0x0F) * 4
		if ihl < 20 || len(ip) < ihl+4 || ip[9] != 17 {
			return tcpFlowKey{}, false
		}
		return tcpFlowKey{
			src:     netip.AddrFrom4([4]byte(ip[12:16])),
			dst:     netip.AddrFrom4([4]byte(ip[16:20])),
			srcPort: binary.BigEndian.Uint16(ip[ihl : ihl+2]),
			dstPort: binary.BigEndian.Uint16(ip[ihl+2 : ihl+4]),
		}, true
	case 6:
		if len(ip) < 44 || ip[6] != 17 {
			return tcpFlowKey{}, false
		}
		return tcpFlowKey{
			src:     netip.AddrFrom16([16]byte(ip[8:24])),
			dst:     netip.AddrFrom16([16]byte(ip[24:40])),
			srcPort: binary.BigEndian.Uint16(ip[40:42]),
			dstPort: binary.BigEndian.Uint16(ip[42:44]),
		}, true
	default:
		return tcpFlowKey{}, false
	}
}

type udpGROFlow struct {
	active    bool
	meta      udpMeta
	gsoSize   int
	segCount  int
	totalLen  int // IP header + UDP header + coalesced payload length (excluding virtio_net_hdr)
	firstBuf  []byte
	firstOff  int
	firstSize int
	buf       [VirtioNetHdrSize + maxGROPacketSize]byte
}

type tcpGROCoalescer struct {
	activeMask    uint16
	flows         [16]groFlow
	enableUDP     bool
	udpActiveMask uint16
	udpFlows      [16]udpGROFlow
}

func (c *tcpGROCoalescer) findUDPFlow(key tcpFlowKey) int {
	if c.udpActiveMask == 0 {
		return -1
	}
	for mask := c.udpActiveMask; mask != 0; mask &= mask - 1 {
		i := bits.TrailingZeros16(mask)
		if c.udpFlows[i].meta.key == key {
			return i
		}
	}
	return -1
}

func (c *tcpGROCoalescer) allocUDPSlot(writeFn func([]byte) error) (int, error) {
	if c.udpActiveMask != 0xFFFF {
		return bits.TrailingZeros16(^c.udpActiveMask), nil
	}
	if err := c.flushUDPSlot(0, writeFn); err != nil {
		return -1, err
	}
	return 0, nil
}

func (c *tcpGROCoalescer) flushUDPSlot(idx int, writeFn func([]byte) error) error {
	f := &c.udpFlows[idx]
	if !f.active {
		return nil
	}
	f.active = false
	c.udpActiveMask &^= 1 << uint(idx)

	if f.segCount == 1 {
		start := f.firstOff - VirtioNetHdrSize
		clear(f.firstBuf[start:f.firstOff])
		return writeFn(f.firstBuf[start : f.firstOff+f.firstSize])
	}

	ip := f.buf[VirtioNetHdrSize : VirtioNetHdrSize+f.totalLen]
	m := f.meta
	if m.isV4 {
		binary.BigEndian.PutUint16(ip[2:4], uint16(f.totalLen))
		ip[10], ip[11] = 0, 0
		binary.BigEndian.PutUint16(ip[10:12], ipv4HeaderChecksum(ip[:m.ipHdrLen]))
	} else {
		binary.BigEndian.PutUint16(ip[4:6], uint16(f.totalLen-40))
	}
	udpLen := uint32(f.totalLen - m.ipHdrLen)
	binary.BigEndian.PutUint16(ip[m.ipHdrLen+4:m.ipHdrLen+6], uint16(udpLen))
	// Linux __udp_gso_segment adjusts checksum via csum16_sub(uh->check, uh->len) + htons(8 + mss),
	// so the partial checksum must include the full coalesced udpLen (un-inverted).
	pSum := foldChecksum(pseudoHeaderSum(ip, 17, udpLen))
	binary.BigEndian.PutUint16(ip[m.ipHdrLen+6:m.ipHdrLen+8], pSum)

	f.buf[0] = virtioNetHdrFNeedsCsum
	f.buf[1] = virtioNetHdrGSOUDPL4
	binary.LittleEndian.PutUint16(f.buf[2:4], uint16(m.ipHdrLen+8))
	binary.LittleEndian.PutUint16(f.buf[4:6], uint16(f.gsoSize))
	binary.LittleEndian.PutUint16(f.buf[6:8], uint16(m.ipHdrLen))
	binary.LittleEndian.PutUint16(f.buf[8:10], 6)
	return writeFn(f.buf[:VirtioNetHdrSize+f.totalLen])
}

func (c *tcpGROCoalescer) findFlow(key tcpFlowKey) int {
	if c.activeMask == 0 {
		return -1
	}
	for mask := c.activeMask; mask != 0; mask &= mask - 1 {
		i := bits.TrailingZeros16(mask)
		if c.flows[i].meta.key == key {
			return i
		}
	}
	return -1
}

func (c *tcpGROCoalescer) allocSlot(writeFn func([]byte) error) (int, error) {
	if c.activeMask != 0xFFFF {
		return bits.TrailingZeros16(^c.activeMask), nil
	}
	if err := c.flushSlot(0, writeFn); err != nil {
		return -1, err
	}
	return 0, nil
}

func (c *tcpGROCoalescer) flushSlot(idx int, writeFn func([]byte) error) error {
	f := &c.flows[idx]
	if !f.active {
		return nil
	}
	f.active = false
	c.activeMask &^= 1 << uint(idx)

	if f.segCount == 1 {
		// Uncoalesced packet: zero the 10-byte virtio_net_hdr in place before offset.
		start := f.firstOff - VirtioNetHdrSize
		clear(f.firstBuf[start:f.firstOff])
		return writeFn(f.firstBuf[start : f.firstOff+f.firstSize])
	}

	ip := f.buf[VirtioNetHdrSize : VirtioNetHdrSize+f.totalLen]
	m := f.meta
	if m.isV4 {
		binary.BigEndian.PutUint16(ip[2:4], uint16(f.totalLen))
		ip[10], ip[11] = 0, 0
		binary.BigEndian.PutUint16(ip[10:12], ipv4HeaderChecksum(ip[:m.ipHdrLen]))
	} else {
		binary.BigEndian.PutUint16(ip[4:6], uint16(f.totalLen-40))
	}
	// Linux GSO_TCPV4/TCPV6 expects the un-inverted pseudo-header checksum with length 0.
	pSum := foldChecksum(pseudoHeaderSum(ip, 6, 0))
	binary.BigEndian.PutUint16(ip[m.ipHdrLen+16:m.ipHdrLen+18], pSum)

	gsoType := uint8(virtioNetHdrGSOTCPV4)
	if !m.isV4 {
		gsoType = virtioNetHdrGSOTCPV6
	}
	f.buf[0] = virtioNetHdrFNeedsCsum
	f.buf[1] = gsoType
	binary.LittleEndian.PutUint16(f.buf[2:4], uint16(m.payOff))
	binary.LittleEndian.PutUint16(f.buf[4:6], uint16(f.gsoSize))
	binary.LittleEndian.PutUint16(f.buf[6:8], uint16(m.ipHdrLen))
	binary.LittleEndian.PutUint16(f.buf[8:10], 16)
	return writeFn(f.buf[:VirtioNetHdrSize+f.totalLen])
}

func (c *tcpGROCoalescer) coalesceBatch(bufs [][]byte, sizes []int, offset int, writeFn func([]byte) error) error {
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	for i := range sizes {
		sz := sizes[i]
		if sz <= 0 || offset+sz > len(bufs[i]) {
			continue
		}
		ip := bufs[i][offset : offset+sz]
		var proto uint8
		if sz >= 20 {
			switch ip[0] >> 4 {
			case 4:
				proto = ip[9]
			case 6:
				if sz >= 40 {
					proto = ip[6]
				}
			}
		}
		if proto == 17 && c.enableUDP {
			m, ok := parseCoalesceableUDP(ip)
			if !ok {
				if c.udpActiveMask != 0 {
					if fk, isUDP := parseUDPFlowKeyOnly(ip); isUDP {
						if slot := c.findUDPFlow(fk); slot >= 0 {
							recordErr(c.flushUDPSlot(slot, writeFn))
						}
					}
				}
				start := offset - VirtioNetHdrSize
				clear(bufs[i][start:offset])
				recordErr(writeFn(bufs[i][start : offset+sz]))
				continue
			}

			slot := c.findUDPFlow(m.key)
			if slot >= 0 {
				f := &c.udpFlows[slot]
				canMerge := f.meta.isV4 == m.isV4 &&
					f.meta.tosOrTC == m.tosOrTC &&
					f.meta.ttlOrHop == m.ttlOrHop &&
					f.meta.df == m.df &&
					m.payLen <= f.gsoSize &&
					f.segCount < maxUDPGROSegments &&
					f.totalLen+m.payLen <= maxGROPacketSize

				if canMerge {
					if f.segCount == 1 {
						copy(f.buf[VirtioNetHdrSize:VirtioNetHdrSize+f.firstSize], f.firstBuf[f.firstOff:f.firstOff+f.firstSize])
					}
					copy(f.buf[VirtioNetHdrSize+f.totalLen:], ip[m.payOff:m.payOff+m.payLen])
					f.totalLen += m.payLen
					f.segCount++
					if m.payLen < f.gsoSize || f.segCount == maxUDPGROSegments {
						recordErr(c.flushUDPSlot(slot, writeFn))
					}
					continue
				}
				recordErr(c.flushUDPSlot(slot, writeFn))
			}

			newSlot, err := c.allocUDPSlot(writeFn)
			if err != nil {
				recordErr(err)
				start := offset - VirtioNetHdrSize
				clear(bufs[i][start:offset])
				recordErr(writeFn(bufs[i][start : offset+sz]))
				continue
			}
			f := &c.udpFlows[newSlot]
			f.active = true
			c.udpActiveMask |= 1 << uint(newSlot)
			f.meta = m
			f.gsoSize = m.payLen
			f.segCount = 1
			f.totalLen = sz
			f.firstBuf = bufs[i]
			f.firstOff = offset
			f.firstSize = sz
			continue
		}
		if proto != 6 || (ip[0]>>4 == 4 && sz < 40) || (ip[0]>>4 == 6 && sz < 60) {
			start := offset - VirtioNetHdrSize
			clear(bufs[i][start:offset])
			recordErr(writeFn(bufs[i][start : offset+sz]))
			continue
		}
		m, ok := parseCoalesceableTCP(ip)
		if !ok {
			if c.activeMask != 0 {
				if fk, isTCP := parseTCPFlowKeyOnly(ip); isTCP {
					if slot := c.findFlow(fk); slot >= 0 {
						recordErr(c.flushSlot(slot, writeFn))
					}
				}
			}
			start := offset - VirtioNetHdrSize
			clear(bufs[i][start:offset])
			recordErr(writeFn(bufs[i][start : offset+sz]))
			continue
		}

		slot := c.findFlow(m.key)
		if slot >= 0 {
			f := &c.flows[slot]
			sameOpts := f.meta.tcpHdrLen == m.tcpHdrLen &&
				bytes.Equal(f.buf[VirtioNetHdrSize+f.meta.ipHdrLen+20:VirtioNetHdrSize+f.meta.payOff], ip[m.ipHdrLen+20:m.payOff])
			idOK := !m.isV4 || m.ipv4ID == f.lastID+1 || (m.df && f.meta.df && m.ipv4ID == f.lastID)
			canMerge := f.meta.isV4 == m.isV4 &&
				f.meta.tosOrTC == m.tosOrTC &&
				f.meta.ttlOrHop == m.ttlOrHop &&
				f.meta.df == m.df &&
				f.meta.ack == m.ack &&
				f.meta.window == m.window &&
				sameOpts &&
				idOK &&
				m.seq == f.nextSeq &&
				m.payLen <= f.gsoSize &&
				f.totalLen+m.payLen <= maxGROPacketSize

			if canMerge {
				if f.segCount == 1 {
					// Materialize the first segment into f.buf on the first merge.
					copy(f.buf[VirtioNetHdrSize:VirtioNetHdrSize+f.firstSize], f.firstBuf[f.firstOff:f.firstOff+f.firstSize])
				}
				copy(f.buf[VirtioNetHdrSize+f.totalLen:], ip[m.payOff:m.payOff+m.payLen])
				f.totalLen += m.payLen
				f.nextSeq += uint32(m.payLen)
				f.lastID = m.ipv4ID
				f.segCount++
				f.buf[VirtioNetHdrSize+m.ipHdrLen+13] |= m.flags & (tcpFlagPSH | tcpFlagFIN)
				if m.payLen < f.gsoSize || m.flags&(tcpFlagPSH|tcpFlagFIN) != 0 {
					recordErr(c.flushSlot(slot, writeFn))
				}
				continue
			}
			recordErr(c.flushSlot(slot, writeFn))
		}

		// First segment of a run: if PSH or FIN is set, emit directly without buffering.
		if m.flags&(tcpFlagPSH|tcpFlagFIN) != 0 {
			start := offset - VirtioNetHdrSize
			clear(bufs[i][start:offset])
			recordErr(writeFn(bufs[i][start : offset+sz]))
			continue
		}

		newSlot, err := c.allocSlot(writeFn)
		if err != nil {
			recordErr(err)
			start := offset - VirtioNetHdrSize
			clear(bufs[i][start:offset])
			recordErr(writeFn(bufs[i][start : offset+sz]))
			continue
		}
		f := &c.flows[newSlot]
		f.active = true
		c.activeMask |= 1 << uint(newSlot)
		f.meta = m
		f.gsoSize = m.payLen
		f.nextSeq = m.seq + uint32(m.payLen)
		f.lastID = m.ipv4ID
		f.segCount = 1
		f.totalLen = sz
		f.firstBuf = bufs[i]
		f.firstOff = offset
		f.firstSize = sz
	}

	for mask := c.activeMask; mask != 0; mask &= mask - 1 {
		i := bits.TrailingZeros16(mask)
		recordErr(c.flushSlot(i, writeFn))
	}
	for mask := c.udpActiveMask; mask != 0; mask &= mask - 1 {
		i := bits.TrailingZeros16(mask)
		recordErr(c.flushUDPSlot(i, writeFn))
	}
	return firstErr
}
