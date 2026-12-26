package tun

import (
	"encoding/binary"
	"testing"
)

func TestBuildPacketTooBigV4(t *testing.T) {
	orig := make([]byte, 60)
	orig[0] = 0x45
	orig[9] = 6 // TCP
	copy(orig[12:16], []byte{10, 200, 12, 1})
	copy(orig[16:20], []byte{10, 200, 1, 1})

	ptb, ok := BuildPacketTooBig(orig, 1280)
	if !ok {
		t.Fatal("expected IPv4 PTB")
	}
	if ptb[0]>>4 != 4 || ptb[9] != 1 || ptb[20] != 3 || ptb[21] != 4 {
		t.Fatalf("unexpected ICMPv4 PTB header: %v", ptb[:28])
	}
	if mtu := binary.BigEndian.Uint16(ptb[26:28]); mtu != 1280 {
		t.Fatalf("unexpected MTU: %d", mtu)
	}
	if csum := onesComplementChecksum(ptb[:20]); csum != 0 {
		t.Fatalf("bad IPv4 checksum residual: %#x", csum)
	}
	if csum := onesComplementChecksum(ptb[20:]); csum != 0 {
		t.Fatalf("bad ICMPv4 checksum residual: %#x", csum)
	}
}

func TestBuildPacketTooBigV6(t *testing.T) {
	orig := make([]byte, 80)
	orig[0] = 0x60
	orig[6] = 6
	orig[8] = 0xfd
	orig[23] = 12
	orig[24] = 0xfd
	orig[39] = 1

	ptb, ok := BuildPacketTooBig(orig, 1280)
	if !ok {
		t.Fatal("expected IPv6 PTB")
	}
	if ptb[0]>>4 != 6 || ptb[6] != 58 || ptb[40] != 2 || ptb[41] != 0 {
		t.Fatalf("unexpected ICMPv6 PTB header: %v", ptb[:48])
	}
	if mtu := binary.BigEndian.Uint32(ptb[44:48]); mtu != 1280 {
		t.Fatalf("unexpected IPv6 MTU: %d", mtu)
	}
	if csum := icmpv6Checksum(ptb[8:24], ptb[24:40], ptb[40:]); csum != 0 {
		t.Fatalf("bad ICMPv6 checksum residual: %#x", csum)
	}
}
