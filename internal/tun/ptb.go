package tun

import "encoding/binary"

func onesComplementChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func icmpv6Checksum(src, dst, icmp []byte) uint16 {
	pseudo := make([]byte, 40+len(icmp))
	copy(pseudo[0:16], src)
	copy(pseudo[16:32], dst)
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(icmp)))
	pseudo[39] = 58 // IPPROTO_ICMPV6
	copy(pseudo[40:], icmp)
	return onesComplementChecksum(pseudo)
}

// BuildPacketTooBig constructs an ICMPv4 Fragmentation Needed (type 3, code 4) or
// ICMPv6 Packet Too Big (type 2, code 0) packet referencing origPkt.
func BuildPacketTooBig(origPkt []byte, mtu uint16) ([]byte, bool) {
	if len(origPkt) < 20 {
		return nil, false
	}
	switch origPkt[0] >> 4 {
	case 4:
		ihl := int(origPkt[0]&0x0F) * 4
		if ihl < 20 || len(origPkt) < ihl {
			return nil, false
		}
		quotedLen := min(len(origPkt), ihl+8)
		totalLen := 20 + 8 + quotedLen
		out := make([]byte, totalLen)
		// Outer IPv4 header
		out[0] = 0x45
		binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
		out[8] = 64
		out[9] = 1 // ICMPv4
		// Reflect destination as source and source as destination so local stack accepts PTB.
		copy(out[12:16], origPkt[16:20])
		copy(out[16:20], origPkt[12:16])
		binary.BigEndian.PutUint16(out[10:12], onesComplementChecksum(out[0:20]))
		// ICMPv4 header: type 3, code 4, next-hop MTU
		icmp := out[20:]
		icmp[0] = 3
		icmp[1] = 4
		binary.BigEndian.PutUint16(icmp[6:8], mtu)
		copy(icmp[8:], origPkt[:quotedLen])
		binary.BigEndian.PutUint16(icmp[2:4], onesComplementChecksum(icmp))
		return out, true
	case 6:
		if len(origPkt) < 40 {
			return nil, false
		}
		quotedLen := min(len(origPkt), 1280-40-8)
		icmpLen := 8 + quotedLen
		out := make([]byte, 40+icmpLen)
		// Outer IPv6 header
		out[0] = 0x60
		binary.BigEndian.PutUint16(out[4:6], uint16(icmpLen))
		out[6] = 58 // ICMPv6
		out[7] = 64
		copy(out[8:24], origPkt[24:40])
		copy(out[24:40], origPkt[8:24])
		// ICMPv6 header: type 2, code 0, MTU
		icmp := out[40:]
		icmp[0] = 2
		icmp[1] = 0
		binary.BigEndian.PutUint32(icmp[4:8], uint32(mtu))
		copy(icmp[8:], origPkt[:quotedLen])
		binary.BigEndian.PutUint16(icmp[2:4], icmpv6Checksum(out[8:24], out[24:40], icmp))
		return out, true
	default:
		return nil, false
	}
}
