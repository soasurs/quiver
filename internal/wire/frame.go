// Package wire implements the Quiver v1 datagram framing and in-place source-routing header.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	Version          uint8 = 1
	HeaderSize             = 8
	MaxHops                = 4
	DefaultTTL       uint8 = 8
	ProbeFrameSize         = 13
	ProbePayloadSize       = 12
)

const (
	FrameData      uint8 = 1
	FrameProbeReq  uint8 = 2
	FrameProbeResp uint8 = 3
)

var (
	ErrShortFrame     = errors.New("wire: frame too short")
	ErrBadVersion     = errors.New("wire: unsupported protocol version")
	ErrBadType        = errors.New("wire: unsupported frame type")
	ErrInvalidHops    = errors.New("wire: invalid hop index or count")
	ErrTTLExpired     = errors.New("wire: TTL expired")
	ErrBufferTooSmall = errors.New("wire: destination buffer too small")
)

// Header is the fixed 8-byte source-routing header for DATA frames.
type Header struct {
	Version uint8
	Type    uint8
	Flags   uint8
	TTL     uint8
	HopIdx  uint8
	HopCnt  uint8
	Path    [MaxHops]uint8
}

// FrameType returns the 4-bit frame type field from the first byte of src.
func FrameType(src []byte) (uint8, error) {
	if len(src) < 1 {
		return 0, ErrShortFrame
	}
	ver := src[0] >> 4
	if ver != Version {
		return 0, fmt.Errorf("%w: %d", ErrBadVersion, ver)
	}
	return src[0] & 0x0F, nil
}

// EncodeHeader writes an 8-byte DATA header into dst.
func EncodeHeader(dst []byte, h Header) error {
	if len(dst) < HeaderSize {
		return ErrBufferTooSmall
	}
	if h.Version == 0 {
		h.Version = Version
	}
	if h.Version != Version {
		return fmt.Errorf("%w: %d", ErrBadVersion, h.Version)
	}
	if h.Type == 0 {
		h.Type = FrameData
	}
	if h.Type != FrameData {
		return fmt.Errorf("%w: %d", ErrBadType, h.Type)
	}
	if h.HopCnt == 0 || h.HopCnt > MaxHops || h.HopIdx >= h.HopCnt {
		return fmt.Errorf("%w: idx=%d cnt=%d", ErrInvalidHops, h.HopIdx, h.HopCnt)
	}
	if h.TTL == 0 {
		h.TTL = DefaultTTL
	}
	dst[0] = (h.Version << 4) | (h.Type & 0x0F)
	dst[1] = h.Flags
	dst[2] = h.TTL
	dst[3] = (h.HopIdx << 4) | (h.HopCnt & 0x0F)
	copy(dst[4:8], h.Path[:])
	return nil
}

// DecodeHeader parses an 8-byte DATA header from src.
func DecodeHeader(src []byte) (Header, error) {
	if len(src) < HeaderSize {
		return Header{}, ErrShortFrame
	}
	ver := src[0] >> 4
	if ver != Version {
		return Header{}, fmt.Errorf("%w: %d", ErrBadVersion, ver)
	}
	typ := src[0] & 0x0F
	if typ != FrameData {
		return Header{}, fmt.Errorf("%w: %d", ErrBadType, typ)
	}
	hopIdx := src[3] >> 4
	hopCnt := src[3] & 0x0F
	if hopCnt == 0 || hopCnt > MaxHops || hopIdx >= hopCnt {
		return Header{}, fmt.Errorf("%w: idx=%d cnt=%d", ErrInvalidHops, hopIdx, hopCnt)
	}
	var h Header
	h.Version = ver
	h.Type = typ
	h.Flags = src[1]
	h.TTL = src[2]
	h.HopIdx = hopIdx
	h.HopCnt = hopCnt
	copy(h.Path[:], src[4:8])
	return h, nil
}

// EncodeDataFrame encodes a DATA header followed by payload into dst, returning bytes written.
func EncodeDataFrame(dst []byte, path []uint8, flags uint8, payload []byte) (int, error) {
	if len(path) == 0 || len(path) > MaxHops {
		return 0, fmt.Errorf("%w: len=%d", ErrInvalidHops, len(path))
	}
	total := HeaderSize + len(payload)
	if len(dst) < total {
		return 0, ErrBufferTooSmall
	}
	var h Header
	h.Version = Version
	h.Type = FrameData
	h.Flags = flags
	h.TTL = DefaultTTL
	h.HopIdx = 0
	h.HopCnt = uint8(len(path))
	copy(h.Path[:], path)
	if err := EncodeHeader(dst[:HeaderSize], h); err != nil {
		return 0, err
	}
	copy(dst[HeaderSize:total], payload)
	return total, nil
}

// AdvanceHop validates and advances a DATA frame header in place for zero-allocation relay forwarding.
// If the frame has reached its final hop (isFinal == true), dst/header are NOT mutated.
// Otherwise TTL is decremented, HopIdx is incremented, and nextHop returns Path[newHopIdx].
func AdvanceHop(buf []byte) (nextHop uint8, isFinal bool, err error) {
	if len(buf) < HeaderSize {
		return 0, false, ErrShortFrame
	}
	ver := buf[0] >> 4
	if ver != Version {
		return 0, false, fmt.Errorf("%w: %d", ErrBadVersion, ver)
	}
	if buf[0]&0x0F != FrameData {
		return 0, false, fmt.Errorf("%w: %d", ErrBadType, buf[0]&0x0F)
	}
	hopIdx := buf[3] >> 4
	hopCnt := buf[3] & 0x0F
	if hopCnt == 0 || hopCnt > MaxHops || hopIdx >= hopCnt {
		return 0, false, fmt.Errorf("%w: idx=%d cnt=%d", ErrInvalidHops, hopIdx, hopCnt)
	}
	if hopIdx == hopCnt-1 {
		return buf[4+hopIdx], true, nil
	}
	ttl := buf[2]
	if ttl <= 1 {
		return 0, false, ErrTTLExpired
	}
	ttl--
	hopIdx++
	buf[2] = ttl
	buf[3] = (hopIdx << 4) | (hopCnt & 0x0F)
	return buf[4+hopIdx], false, nil
}

// EncodeProbe writes a 13-byte PROBE_REQ or PROBE_RESP frame into dst.
func EncodeProbe(dst []byte, typ uint8, seq uint32, sendMonoNS int64) (int, error) {
	if typ != FrameProbeReq && typ != FrameProbeResp {
		return 0, fmt.Errorf("%w: %d", ErrBadType, typ)
	}
	if len(dst) < ProbeFrameSize {
		return 0, ErrBufferTooSmall
	}
	dst[0] = (Version << 4) | (typ & 0x0F)
	binary.BigEndian.PutUint32(dst[1:5], seq)
	binary.BigEndian.PutUint64(dst[5:13], uint64(sendMonoNS))
	return ProbeFrameSize, nil
}

// DecodeProbe parses a PROBE_REQ or PROBE_RESP frame from src.
func DecodeProbe(src []byte) (typ uint8, seq uint32, sendMonoNS int64, err error) {
	if len(src) < ProbeFrameSize {
		return 0, 0, 0, ErrShortFrame
	}
	ver := src[0] >> 4
	if ver != Version {
		return 0, 0, 0, fmt.Errorf("%w: %d", ErrBadVersion, ver)
	}
	typ = src[0] & 0x0F
	if typ != FrameProbeReq && typ != FrameProbeResp {
		return 0, 0, 0, fmt.Errorf("%w: %d", ErrBadType, typ)
	}
	seq = binary.BigEndian.Uint32(src[1:5])
	sendMonoNS = int64(binary.BigEndian.Uint64(src[5:13]))
	return typ, seq, sendMonoNS, nil
}
