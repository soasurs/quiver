package wire

import (
	"bytes"
	"errors"
	"testing"
)

func TestHeaderRoundTrip(t *testing.T) {
	in := Header{
		Version: Version,
		Type:    FrameData,
		Flags:   0x03,
		TTL:     8,
		HopIdx:  0,
		HopCnt:  3,
		Path:    [MaxHops]uint8{101, 1, 4, 0},
	}
	var buf [HeaderSize]byte
	if err := EncodeHeader(buf[:], in); err != nil {
		t.Fatalf("EncodeHeader: %v", err)
	}
	got, err := DecodeHeader(buf[:])
	if err != nil {
		t.Fatalf("DecodeHeader: %v", err)
	}
	if got != in {
		t.Fatalf("header mismatch: got %+v want %+v", got, in)
	}
}

func TestAdvanceHopMultiHop(t *testing.T) {
	payload := []byte("hello-quiver")
	frame := make([]byte, HeaderSize+len(payload))
	n, err := EncodeDataFrame(frame, []uint8{101, 1, 4}, 0, payload)
	if err != nil {
		t.Fatalf("EncodeDataFrame: %v", err)
	}
	frame = frame[:n]

	next, final, err := AdvanceHop(frame)
	if err != nil || final || next != 1 {
		t.Fatalf("hop 0->1: next=%d final=%v err=%v", next, final, err)
	}
	next, final, err = AdvanceHop(frame)
	if err != nil || final || next != 4 {
		t.Fatalf("hop 1->2: next=%d final=%v err=%v", next, final, err)
	}
	dest, final, err := AdvanceHop(frame)
	if err != nil || !final || dest != 4 {
		t.Fatalf("final hop: dest=%d final=%v err=%v", dest, final, err)
	}
	if !bytes.Equal(frame[HeaderSize:], payload) {
		t.Fatalf("payload corrupted: %q", frame[HeaderSize:])
	}
	h, err := DecodeHeader(frame)
	if err != nil {
		t.Fatalf("DecodeHeader: %v", err)
	}
	if h.TTL != DefaultTTL-2 || h.HopIdx != 2 || h.HopCnt != 3 {
		t.Fatalf("unexpected header state: %+v", h)
	}
}

func TestAdvanceHopTTLExpired(t *testing.T) {
	var buf [HeaderSize]byte
	if err := EncodeHeader(buf[:], Header{
		TTL:    1,
		HopIdx: 0,
		HopCnt: 2,
		Path:   [MaxHops]uint8{101, 1},
	}); err != nil {
		t.Fatalf("EncodeHeader: %v", err)
	}
	if _, _, err := AdvanceHop(buf[:]); !errors.Is(err, ErrTTLExpired) {
		t.Fatalf("expected ErrTTLExpired, got %v", err)
	}
}

func TestProbeRoundTrip(t *testing.T) {
	var buf [ProbeFrameSize]byte
	n, err := EncodeProbe(buf[:], FrameProbeReq, 42, 123456789012345)
	if err != nil || n != ProbeFrameSize {
		t.Fatalf("EncodeProbe: n=%d err=%v", n, err)
	}
	typ, seq, sendNS, err := DecodeProbe(buf[:n])
	if err != nil {
		t.Fatalf("DecodeProbe: %v", err)
	}
	if typ != FrameProbeReq || seq != 42 || sendNS != 123456789012345 {
		t.Fatalf("unexpected probe: typ=%d seq=%d ns=%d", typ, seq, sendNS)
	}
}

func TestMalformedFrames(t *testing.T) {
	if _, err := DecodeHeader([]byte{0x11, 0, 0}); !errors.Is(err, ErrShortFrame) {
		t.Fatalf("expected ErrShortFrame, got %v", err)
	}
	badVer := []byte{0x21, 0, 8, 0x01, 1, 0, 0, 0}
	if _, err := DecodeHeader(badVer); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("expected ErrBadVersion, got %v", err)
	}
	badHops := []byte{0x11, 0, 8, 0x22, 1, 2, 0, 0}
	if _, err := DecodeHeader(badHops); !errors.Is(err, ErrInvalidHops) {
		t.Fatalf("expected ErrInvalidHops, got %v", err)
	}
	badType := []byte{0x12, 0, 8, 0x01, 1, 0, 0, 0}
	if _, err := DecodeHeader(badType); !errors.Is(err, ErrBadType) {
		t.Fatalf("expected ErrBadType, got %v", err)
	}
	if _, err := EncodeDataFrame(make([]byte, 32), []uint8{1, 2, 3, 4, 5}, 0, nil); !errors.Is(err, ErrInvalidHops) {
		t.Fatalf("expected ErrInvalidHops for 5 hops, got %v", err)
	}
}
