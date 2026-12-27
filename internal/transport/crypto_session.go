package transport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/soasurs/quiver/internal/pki"
	"github.com/soasurs/quiver/internal/wire"
)

const (
	// MaxPlaintextSize bounds Quiver frames inside a single unfragmented UDP packet:
	// 1380B plaintext + 28B AEAD overhead + 28B IP/UDP = 1436B (<= 1452B PPPoE/typical WAN MTU).
	MaxPlaintextSize = 1380

	aeadHeaderSize = 12 // 4B SessionID + 8B Counter (also used as GCM Nonce & AAD)
	aeadTagSize    = 16

	// DataHeadroom is the reserved prefix before an IP packet for in-place
	// AEAD header (12B) + Quiver source-routing header (8B) framing.
	DataHeadroom  = aeadHeaderSize + wire.HeaderSize
	AEADTagSize   = aeadTagSize
	MaxBatchSize  = 64
	PacketBufSize = 2048

	defaultRekeyInterval      = 50 * time.Minute
	defaultRekeyGrace         = 30 * time.Second
	defaultSessionIdleTimeout = 45 * time.Second
	pendingInTTL              = 15 * time.Second
	recentRespTTL             = 5 * time.Second
	recentRespMaxSize         = 64
	maxPacketsPerKey          = uint64(1) << 32

	hsMagic0          = 0x51
	hsMagic1          = 0x02
	hsVersion         = 1
	hsMsgInit         = 1
	hsMsgResp         = 2
	hsChunkHeaderSize = 20 // [0,0,0,0][magic0,magic1][msgType][0][hsID 8B][idx 2B][cnt 2B]
	hsMaxChunkPayload = 1100
	hsMaxChunks       = 32
	hsMaxPending      = 256
	hsMaxPendingPerIP = 4
	hsReassembleTTL   = 5 * time.Second
	hsTimestampSkew   = 120 * time.Second
	hsRateLimitWindow = 10 * time.Second
	hsRateLimitMax    = 20
	hsRateLimitMaxIPs = 1024
	initReplayTTL     = 5 * time.Minute
	initReplayMaxSize = 1024

	hsInitDomain       = "quiver-pq-hs-v1-init"
	hsRespDomain       = "quiver-pq-hs-v1-resp"
	hsTranscriptDomain = "quiver-pq-hs-v1-transcript"

	replayWindowBits  = 2048
	replayWindowWords = replayWindowBits / 64
)

var (
	errBadPacket     = errors.New("transport: malformed packet")
	errReplayPacket  = errors.New("transport: replayed or stale packet")
	errKeyExhausted  = errors.New("transport: session key packet limit reached")
	errBadHandshake  = errors.New("transport: invalid handshake message")
	errClockSkew     = errors.New("transport: handshake timestamp outside skew window")
	errInitReplayed  = errors.New("transport: replayed handshake init")
	errCertRevoked   = errors.New("transport: peer certificate revoked")
	errSessionClosed = errors.New("transport: session closed")
)

// DatagramTooLargeError is returned when a Quiver frame exceeds MaxPlaintextSize.
type DatagramTooLargeError struct {
	MaxDatagramPayloadSize int
}

func (e *DatagramTooLargeError) Error() string {
	return fmt.Sprintf("transport: datagram exceeds max payload size %d", e.MaxDatagramPayloadSize)
}

// replayWindow is a 2048-bit sliding anti-replay window guarded by a mutex.
type replayWindow struct {
	mu          sync.Mutex
	initialized bool
	maxSeq      uint64
	bitmap      [replayWindowWords]uint64
}

func (w *replayWindow) isAllowedLocked(seq uint64) bool {
	if seq == 0 {
		return false
	}
	if !w.initialized || seq > w.maxSeq {
		return true
	}
	diff := w.maxSeq - seq
	if diff >= replayWindowBits {
		return false
	}
	return (w.bitmap[diff/64] & (uint64(1) << (diff % 64))) == 0
}

// check performs a read-only pre-check before AEAD decryption.
func (w *replayWindow) check(seq uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.isAllowedLocked(seq)
}

// accept commits seq into the window after AEAD authentication succeeds.
func (w *replayWindow) accept(seq uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.acceptLocked(seq)
}

func (w *replayWindow) acceptLocked(seq uint64) bool {
	if !w.isAllowedLocked(seq) {
		return false
	}
	if !w.initialized {
		w.initialized = true
		w.maxSeq = seq
		w.bitmap[0] = 1
		return true
	}
	if seq > w.maxSeq {
		shift := seq - w.maxSeq
		if shift >= replayWindowBits {
			clear(w.bitmap[:])
		} else {
			wordShift := shift / 64
			bitShift := shift % 64
			for i := replayWindowWords - 1; i >= 0; i-- {
				src := i - int(wordShift)
				var v uint64
				if src >= 0 {
					v = w.bitmap[src] << bitShift
					if bitShift > 0 && src-1 >= 0 {
						v |= w.bitmap[src-1] >> (64 - bitShift)
					}
				}
				w.bitmap[i] = v
			}
		}
		w.maxSeq = seq
		w.bitmap[0] |= 1
		return true
	}
	diff := w.maxSeq - seq
	w.bitmap[diff/64] |= uint64(1) << (diff % 64)
	return true
}

// aeadSession represents one authenticated AES-256-GCM directional session pair.
type aeadSession struct {
	peerID     uint8
	peerSerial string
	familySlot uint8
	rxSID      uint32
	txSID      uint32
	rxAEAD     cipher.AEAD
	txAEAD     cipher.AEAD
	txCounter  atomic.Uint64
	replay     replayWindow
	remoteAddr atomic.Pointer[netip.AddrPort]
	createdAt  time.Time
	lastRxNS   atomic.Int64
	demotedAt  atomic.Int64
	pendingIn  atomic.Bool
	closed     atomic.Bool
	tracker    *probeTracker
}

func normalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() {
		return ap
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func (s *aeadSession) encrypt(dst, plaintext []byte) ([]byte, error) {
	if s.closed.Load() {
		return nil, errSessionClosed
	}
	if len(plaintext) > MaxPlaintextSize {
		return nil, &DatagramTooLargeError{MaxDatagramPayloadSize: MaxPlaintextSize}
	}
	seq := s.txCounter.Add(1)
	if seq >= maxPacketsPerKey {
		return nil, errKeyExhausted
	}
	need := aeadHeaderSize + len(plaintext) + aeadTagSize
	if cap(dst) < need {
		dst = make([]byte, aeadHeaderSize, need)
	} else {
		dst = dst[:aeadHeaderSize]
	}
	binary.BigEndian.PutUint32(dst[0:4], s.txSID)
	binary.BigEndian.PutUint64(dst[4:12], seq)
	// The 12-byte header doubles as the GCM Nonce and AAD.
	out := s.txAEAD.Seal(dst[:aeadHeaderSize], dst[:aeadHeaderSize], plaintext, dst[:aeadHeaderSize])
	return out, nil
}

func (s *aeadSession) decrypt(dst, pkt []byte) ([]byte, error) {
	if s.closed.Load() {
		return nil, errSessionClosed
	}
	if len(pkt) < aeadHeaderSize+aeadTagSize+1 {
		return nil, errBadPacket
	}
	counter := binary.BigEndian.Uint64(pkt[4:12])
	if !s.replay.check(counter) {
		return nil, errReplayPacket
	}
	plain, err := s.rxAEAD.Open(dst[:0], pkt[:aeadHeaderSize], pkt[aeadHeaderSize:], pkt[:aeadHeaderSize])
	if err != nil {
		return nil, err
	}
	if !s.replay.accept(counter) {
		return nil, errReplayPacket
	}
	s.lastRxNS.Store(time.Now().UnixNano())
	return plain, nil
}

// encryptInPlace seals the plaintext frame already residing at buf[aeadHeaderSize : aeadHeaderSize+plainLen]
// without copying payload bytes. cap(buf) must be at least aeadHeaderSize + plainLen + aeadTagSize.
func (s *aeadSession) encryptInPlace(buf []byte, plainLen int) ([]byte, error) {
	if s.closed.Load() {
		return nil, errSessionClosed
	}
	if plainLen > MaxPlaintextSize {
		return nil, &DatagramTooLargeError{MaxDatagramPayloadSize: MaxPlaintextSize}
	}
	need := aeadHeaderSize + plainLen + aeadTagSize
	if cap(buf) < need {
		return nil, errBadPacket
	}
	seq := s.txCounter.Add(1)
	if seq >= maxPacketsPerKey {
		return nil, errKeyExhausted
	}
	buf = buf[:need]
	binary.BigEndian.PutUint32(buf[0:4], s.txSID)
	binary.BigEndian.PutUint64(buf[4:12], seq)
	// The 12-byte header doubles as the GCM Nonce and AAD; dst and plaintext overlap exactly.
	s.txAEAD.Seal(buf[aeadHeaderSize:aeadHeaderSize], buf[:aeadHeaderSize], buf[aeadHeaderSize:aeadHeaderSize+plainLen], buf[:aeadHeaderSize])
	return buf, nil
}

// decryptInPlace authenticates and decrypts pkt in place, returning the plaintext slice
// aliasing pkt[aeadHeaderSize : len(pkt)-aeadTagSize].
// It is single-reader (called solely by PeerPool.recvLoop), so it updates the anti-replay
// window without locking and leaves lastRxNS updates to the caller's batch-level timestamp.
func (s *aeadSession) decryptInPlace(pkt []byte) ([]byte, error) {
	if s.closed.Load() {
		return nil, errSessionClosed
	}
	if len(pkt) < aeadHeaderSize+aeadTagSize+1 {
		return nil, errBadPacket
	}
	counter := binary.BigEndian.Uint64(pkt[4:12])
	if !s.replay.isAllowedLocked(counter) {
		return nil, errReplayPacket
	}
	plain, err := s.rxAEAD.Open(pkt[aeadHeaderSize:aeadHeaderSize], pkt[:aeadHeaderSize], pkt[aeadHeaderSize:], pkt[:aeadHeaderSize])
	if err != nil {
		return nil, err
	}
	if !s.replay.acceptLocked(counter) {
		return nil, errReplayPacket
	}
	return plain, nil
}

// Handshake chunk framing and bounded reassembly.

type hsChunkKey struct {
	addr    netip.AddrPort
	hsID    uint64
	msgType uint8
}

type hsReassembly struct {
	chunks    [][]byte
	received  int
	totalLen  int
	createdAt time.Time
}

type hsReassembler struct {
	mu       sync.Mutex
	pending  map[hsChunkKey]*hsReassembly
	ipCounts map[netip.Addr]int
}

func newHSReassembler() *hsReassembler {
	return &hsReassembler{
		pending:  make(map[hsChunkKey]*hsReassembly),
		ipCounts: make(map[netip.Addr]int),
	}
}

func splitHandshakeChunks(hsID uint64, msgType uint8, payload []byte) [][]byte {
	cnt := (len(payload) + hsMaxChunkPayload - 1) / hsMaxChunkPayload
	if cnt == 0 {
		cnt = 1
	}
	chunks := make([][]byte, 0, cnt)
	for idx := range cnt {
		start := idx * hsMaxChunkPayload
		end := min(start+hsMaxChunkPayload, len(payload))
		pkt := make([]byte, hsChunkHeaderSize+(end-start))
		// pkt[0:4] == 0 marks handshake frame on the wire.
		pkt[4] = hsMagic0
		pkt[5] = hsMagic1
		pkt[6] = msgType
		pkt[7] = 0
		binary.BigEndian.PutUint64(pkt[8:16], hsID)
		binary.BigEndian.PutUint16(pkt[16:18], uint16(idx))
		binary.BigEndian.PutUint16(pkt[18:20], uint16(cnt))
		copy(pkt[hsChunkHeaderSize:], payload[start:end])
		chunks = append(chunks, pkt)
	}
	return chunks
}

func (r *hsReassembler) deleteLocked(k hsChunkKey) {
	delete(r.pending, k)
	ip := k.addr.Addr().Unmap()
	if c := r.ipCounts[ip]; c <= 1 {
		delete(r.ipCounts, ip)
	} else {
		r.ipCounts[ip] = c - 1
	}
}

func (r *hsReassembler) evictOneLocked(matchIP netip.Addr, filterByIP bool) {
	var victim hsChunkKey
	var victimAt time.Time
	victimSingle := false
	found := false
	for k, v := range r.pending {
		if filterByIP && k.addr.Addr().Unmap() != matchIP {
			continue
		}
		isSingle := v.received <= 1
		if !found || (isSingle && !victimSingle) || (isSingle == victimSingle && v.createdAt.Before(victimAt)) {
			victim = k
			victimAt = v.createdAt
			victimSingle = isSingle
			found = true
		}
	}
	if found {
		r.deleteLocked(victim)
	}
}

func (r *hsReassembler) add(addr netip.AddrPort, pkt []byte, now time.Time) (msgType uint8, hsID uint64, full []byte, ok bool) {
	if len(pkt) < hsChunkHeaderSize+1 {
		return 0, 0, nil, false
	}
	if pkt[4] != hsMagic0 || pkt[5] != hsMagic1 || pkt[7] != 0 {
		return 0, 0, nil, false
	}
	msgType = pkt[6]
	if msgType != hsMsgInit && msgType != hsMsgResp {
		return 0, 0, nil, false
	}
	hsID = binary.BigEndian.Uint64(pkt[8:16])
	idx := int(binary.BigEndian.Uint16(pkt[16:18]))
	cnt := int(binary.BigEndian.Uint16(pkt[18:20]))
	if cnt == 0 || cnt > hsMaxChunks || idx >= cnt {
		return 0, 0, nil, false
	}
	chunkData := pkt[hsChunkHeaderSize:]
	if len(chunkData) > hsMaxChunkPayload {
		return 0, 0, nil, false
	}

	normAddr := normalizeAddrPort(addr)
	ip := normAddr.Addr().Unmap()
	key := hsChunkKey{addr: normAddr, hsID: hsID, msgType: msgType}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)

	entry, exists := r.pending[key]
	if !exists {
		if r.ipCounts[ip] >= hsMaxPendingPerIP {
			r.evictOneLocked(ip, true)
		}
		if len(r.pending) >= hsMaxPending {
			r.evictOneLocked(netip.Addr{}, false)
		}
		entry = &hsReassembly{
			chunks:    make([][]byte, cnt),
			createdAt: now,
		}
		r.pending[key] = entry
		r.ipCounts[ip]++
	} else if len(entry.chunks) != cnt {
		return 0, 0, nil, false
	}

	if entry.chunks[idx] == nil {
		cp := make([]byte, len(chunkData))
		copy(cp, chunkData)
		entry.chunks[idx] = cp
		entry.received++
		entry.totalLen += len(cp)
	}
	if entry.received < cnt {
		return 0, 0, nil, false
	}

	r.deleteLocked(key)
	full = make([]byte, 0, entry.totalLen)
	for _, c := range entry.chunks {
		full = append(full, c...)
	}
	return msgType, hsID, full, true
}

func (r *hsReassembler) prune(now time.Time) {
	r.mu.Lock()
	r.pruneLocked(now)
	r.mu.Unlock()
}

func (r *hsReassembler) pruneLocked(now time.Time) {
	cutoff := now.Add(-hsReassembleTTL)
	for k, v := range r.pending {
		if v.createdAt.Before(cutoff) {
			r.deleteLocked(k)
		}
	}
}

type hsRateEntry struct {
	windowStart time.Time
	count       int
}

type hsRateLimiter struct {
	mu      sync.Mutex
	entries map[netip.Addr]*hsRateEntry
}

func newHSRateLimiter() *hsRateLimiter {
	return &hsRateLimiter{entries: make(map[netip.Addr]*hsRateEntry)}
}

func (l *hsRateLimiter) allow(ip netip.Addr, now time.Time) bool {
	ip = ip.Unmap()
	l.mu.Lock()
	defer l.mu.Unlock()
	if ent, ok := l.entries[ip]; ok {
		if now.Sub(ent.windowStart) >= hsRateLimitWindow {
			ent.windowStart = now
			ent.count = 1
			return true
		}
		if ent.count >= hsRateLimitMax {
			return false
		}
		ent.count++
		return true
	}
	if len(l.entries) >= hsRateLimitMaxIPs {
		l.pruneLocked(now)
		if len(l.entries) >= hsRateLimitMaxIPs {
			var oldestIP netip.Addr
			var oldestAt time.Time
			first := true
			for k, v := range l.entries {
				if first || v.windowStart.Before(oldestAt) {
					oldestIP = k
					oldestAt = v.windowStart
					first = false
				}
			}
			delete(l.entries, oldestIP)
		}
	}
	l.entries[ip] = &hsRateEntry{windowStart: now, count: 1}
	return true
}

func (l *hsRateLimiter) prune(now time.Time) {
	l.mu.Lock()
	l.pruneLocked(now)
	l.mu.Unlock()
}

func (l *hsRateLimiter) pruneLocked(now time.Time) {
	cutoff := now.Add(-hsRateLimitWindow)
	for k, v := range l.entries {
		if v.windowStart.Before(cutoff) {
			delete(l.entries, k)
		}
	}
}

type initNonceKey struct {
	nodeID uint8
	nonce  [16]byte
}

type initReplayCache struct {
	mu   sync.Mutex
	seen map[initNonceKey]time.Time
}

func newInitReplayCache() *initReplayCache {
	return &initReplayCache{seen: make(map[initNonceKey]time.Time)}
}

func (c *initReplayCache) checkAndAdd(nodeID uint8, nonce [16]byte, now time.Time) bool {
	k := initNonceKey{nodeID: nodeID, nonce: nonce}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)
	if _, exists := c.seen[k]; exists {
		return false
	}
	if len(c.seen) >= initReplayMaxSize {
		// Evict oldest entry when full.
		var oldestKey initNonceKey
		var oldestAt time.Time
		first := true
		for ek, at := range c.seen {
			if first || at.Before(oldestAt) {
				oldestKey = ek
				oldestAt = at
				first = false
			}
		}
		delete(c.seen, oldestKey)
	}
	c.seen[k] = now
	return true
}

func (c *initReplayCache) prune(now time.Time) {
	c.mu.Lock()
	c.pruneLocked(now)
	c.mu.Unlock()
}

func (c *initReplayCache) pruneLocked(now time.Time) {
	cutoff := now.Add(-initReplayTTL)
	for k, at := range c.seen {
		if at.Before(cutoff) {
			delete(c.seen, k)
		}
	}
}

func extractInitKey(payload []byte) (initID uint8, nonce [16]byte, ok bool) {
	if len(payload) < 32 {
		return 0, nonce, false
	}
	initID = payload[1]
	copy(nonce[:], payload[16:32])
	return initID, nonce, true
}

type cachedResp struct {
	addr      netip.AddrPort
	chunks    [][]byte
	createdAt time.Time
}

type recentRespCache struct {
	mu      sync.Mutex
	entries map[initNonceKey]cachedResp
}

func newRecentRespCache() *recentRespCache {
	return &recentRespCache{entries: make(map[initNonceKey]cachedResp)}
}

func (c *recentRespCache) put(nodeID uint8, nonce [16]byte, addr netip.AddrPort, chunks [][]byte, now time.Time) {
	k := initNonceKey{nodeID: nodeID, nonce: nonce}
	cpChunks := make([][]byte, len(chunks))
	for i, ch := range chunks {
		cp := make([]byte, len(ch))
		copy(cp, ch)
		cpChunks[i] = cp
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)
	if len(c.entries) >= recentRespMaxSize {
		var oldestKey initNonceKey
		var oldestAt time.Time
		first := true
		for ek, ev := range c.entries {
			if first || ev.createdAt.Before(oldestAt) {
				oldestKey = ek
				oldestAt = ev.createdAt
				first = false
			}
		}
		delete(c.entries, oldestKey)
	}
	c.entries[k] = cachedResp{
		addr:      normalizeAddrPort(addr),
		chunks:    cpChunks,
		createdAt: now,
	}
}

func (c *recentRespCache) get(nodeID uint8, nonce [16]byte, addr netip.AddrPort, now time.Time) ([][]byte, bool) {
	k := initNonceKey{nodeID: nodeID, nonce: nonce}
	norm := normalizeAddrPort(addr)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)
	entry, ok := c.entries[k]
	if !ok || entry.addr != norm || now.Sub(entry.createdAt) > recentRespTTL {
		return nil, false
	}
	return entry.chunks, true
}

func (c *recentRespCache) prune(now time.Time) {
	c.mu.Lock()
	c.pruneLocked(now)
	c.mu.Unlock()
}

func (c *recentRespCache) pruneLocked(now time.Time) {
	cutoff := now.Add(-recentRespTTL)
	for k, ev := range c.entries {
		if ev.createdAt.Before(cutoff) {
			delete(c.entries, k)
		}
	}
}

// Hybrid post-quantum handshake (ML-DSA-65 + P-384 ECDH + ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM).

func randomNonZeroSID() (uint32, error) {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		v := binary.BigEndian.Uint32(b[:])
		if v != 0 {
			return v, nil
		}
	}
}

func randomHSID() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b[:]), nil
}

func appendU16Bytes(dst []byte, b []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b)))
	return append(dst, b...)
}

func appendU32Bytes(dst []byte, b []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(b)))
	return append(dst, b...)
}

func readU16Bytes(src []byte, off int) ([]byte, int, error) {
	if off+2 > len(src) {
		return nil, 0, errBadHandshake
	}
	n := int(binary.BigEndian.Uint16(src[off : off+2]))
	off += 2
	if off+n > len(src) {
		return nil, 0, errBadHandshake
	}
	return src[off : off+n], off + n, nil
}

func readU32Bytes(src []byte, off int) ([]byte, int, error) {
	if off+4 > len(src) {
		return nil, 0, errBadHandshake
	}
	n := int(binary.BigEndian.Uint32(src[off : off+4]))
	off += 4
	if n > len(src)-off {
		return nil, 0, errBadHandshake
	}
	return src[off : off+n], off + n, nil
}

func initSignDigest(initBody []byte) [48]byte {
	h := sha512.New384()
	h.Write([]byte(hsInitDomain))
	h.Write(initBody)
	var out [48]byte
	h.Sum(out[:0])
	return out
}

func respSignDigest(initBody, respBody []byte) [48]byte {
	ih := sha512.Sum384(initBody)
	h := sha512.New384()
	h.Write([]byte(hsRespDomain))
	h.Write(ih[:])
	h.Write(respBody)
	var out [48]byte
	h.Sum(out[:0])
	return out
}

func deriveSessionKeys(initBody, respBody, ssP384, ssMLKEM []byte) (txI2R, txR2I cipher.AEAD, err error) {
	th := sha512.New384()
	th.Write([]byte(hsTranscriptDomain))
	th.Write(initBody)
	th.Write(respBody)
	transcript := th.Sum(nil)

	ikm := make([]byte, 0, len(ssP384)+len(ssMLKEM))
	defer clear(ikm)
	ikm = append(ikm, ssP384...)
	ikm = append(ikm, ssMLKEM...)

	prk, err := hkdf.Extract(sha512.New384, ikm, transcript)
	if err != nil {
		return nil, nil, err
	}
	defer clear(prk)
	keyI2R, err := hkdf.Expand(sha512.New384, prk, "quiver-v2-i2r", 32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(keyI2R)
	keyR2I, err := hkdf.Expand(sha512.New384, prk, "quiver-v2-r2i", 32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(keyR2I)
	bI2R, err := aes.NewCipher(keyI2R)
	if err != nil {
		return nil, nil, err
	}
	bR2I, err := aes.NewCipher(keyR2I)
	if err != nil {
		return nil, nil, err
	}
	aI2R, err := cipher.NewGCM(bI2R)
	if err != nil {
		return nil, nil, err
	}
	aR2I, err := cipher.NewGCM(bR2I)
	if err != nil {
		return nil, nil, err
	}
	return aI2R, aR2I, nil
}

type pendingHandshake struct {
	hsID         uint64
	targetPeerID uint8
	initSID      uint32
	initNonce    [16]byte
	initBody     []byte
	p384Priv     *ecdh.PrivateKey
	mlkemDK      *mlkem.DecapsulationKey1024
	rawChunks    [][]byte
	done         chan *aeadSession
	createdAt    time.Time
}

func buildHandshakeInit(localID, targetPeerID uint8, leafCert *x509.Certificate, privKey *mldsa.PrivateKey, now time.Time) (*pendingHandshake, error) {
	hsID, err := randomHSID()
	if err != nil {
		return nil, err
	}
	initSID, err := randomNonZeroSID()
	if err != nil {
		return nil, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	p384Priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mlkemDK, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}

	body := make([]byte, 0, 32+97+1568+len(leafCert.Raw))
	body = append(body, hsVersion, localID, targetPeerID, 0)
	body = binary.BigEndian.AppendUint32(body, initSID)
	body = binary.BigEndian.AppendUint64(body, uint64(now.Unix()))
	body = append(body, nonce[:]...)
	body = appendU16Bytes(body, p384Priv.PublicKey().Bytes())
	body = appendU16Bytes(body, mlkemDK.EncapsulationKey().Bytes())
	body = appendU32Bytes(body, leafCert.Raw)

	digest := initSignDigest(body)
	sig, err := privKey.Sign(rand.Reader, digest[:], nil)
	if err != nil {
		return nil, err
	}
	full := appendU32Bytes(append([]byte(nil), body...), sig)
	chunks := splitHandshakeChunks(hsID, hsMsgInit, full)

	return &pendingHandshake{
		hsID:         hsID,
		targetPeerID: targetPeerID,
		initSID:      initSID,
		initNonce:    nonce,
		initBody:     body,
		p384Priv:     p384Priv,
		mlkemDK:      mlkemDK,
		rawChunks:    chunks,
		done:         make(chan *aeadSession, 1),
		createdAt:    now,
	}, nil
}

func processHandshakeInit(
	hsID uint64,
	payload []byte,
	localID uint8,
	caPool *x509.CertPool,
	leafCert *x509.Certificate,
	privKey *mldsa.PrivateKey,
	replayCache *initReplayCache,
	revoked map[string]struct{},
	allowPeer func(uint8) bool,
	now time.Time,
) (sess *aeadSession, respChunks [][]byte, err error) {
	if len(payload) < 32 {
		return nil, nil, errBadHandshake
	}
	if payload[0] != hsVersion || payload[3] != 0 {
		return nil, nil, errBadHandshake
	}
	initID := payload[1]
	expectedRespID := payload[2]
	if initID == 0 || initID == localID || (expectedRespID != 0 && expectedRespID != localID) {
		return nil, nil, errBadHandshake
	}
	if allowPeer != nil && !allowPeer(initID) {
		return nil, nil, fmt.Errorf("transport: peer %d not allowed", initID)
	}
	initSID := binary.BigEndian.Uint32(payload[4:8])
	if initSID == 0 {
		return nil, nil, errBadHandshake
	}
	tsSec := int64(binary.BigEndian.Uint64(payload[8:16]))
	delta := now.Sub(time.Unix(tsSec, 0))
	if delta < -hsTimestampSkew || delta > hsTimestampSkew {
		return nil, nil, errClockSkew
	}
	var initNonce [16]byte
	copy(initNonce[:], payload[16:32])

	p384Bytes, off, err := readU16Bytes(payload, 32)
	if err != nil {
		return nil, nil, err
	}
	ekBytes, off, err := readU16Bytes(payload, off)
	if err != nil {
		return nil, nil, err
	}
	certDER, off, err := readU32Bytes(payload, off)
	if err != nil {
		return nil, nil, err
	}
	bodyEnd := off
	sig, off, err := readU32Bytes(payload, off)
	if err != nil || off != len(payload) {
		return nil, nil, errBadHandshake
	}
	initBody := payload[:bodyEnd]

	peerCert, peerPub, certNodeID, err := pki.VerifyPeerCert(caPool, certDER, initID)
	if err != nil || certNodeID != initID {
		return nil, nil, fmt.Errorf("transport: init cert verify failed: %w", err)
	}
	if pki.IsSerialRevoked(peerCert, revoked) {
		return nil, nil, errCertRevoked
	}
	digest := initSignDigest(initBody)
	if err := mldsa.Verify(peerPub, digest[:], sig, nil); err != nil {
		return nil, nil, fmt.Errorf("transport: init signature invalid: %w", err)
	}
	if replayCache != nil && !replayCache.checkAndAdd(initID, initNonce, now) {
		return nil, nil, errInitReplayed
	}

	peerP384, err := ecdh.P384().NewPublicKey(p384Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("transport: invalid init P-384 key: %w", err)
	}
	peerEK, err := mlkem.NewEncapsulationKey1024(ekBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("transport: invalid init ML-KEM-1024 key: %w", err)
	}

	respSID, err := randomNonZeroSID()
	if err != nil {
		return nil, nil, err
	}
	var respNonce [16]byte
	if _, err := rand.Read(respNonce[:]); err != nil {
		return nil, nil, err
	}
	respP384Priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ssP384, err := respP384Priv.ECDH(peerP384)
	if err != nil {
		return nil, nil, err
	}
	ssMLKEM, mlkemCT := peerEK.Encapsulate()

	respBody := make([]byte, 0, 44+97+len(mlkemCT)+len(leafCert.Raw))
	respBody = append(respBody, hsVersion, localID, initID, 0)
	respBody = binary.BigEndian.AppendUint32(respBody, respSID)
	respBody = binary.BigEndian.AppendUint32(respBody, initSID)
	respBody = append(respBody, initNonce[:]...)
	respBody = append(respBody, respNonce[:]...)
	respBody = appendU16Bytes(respBody, respP384Priv.PublicKey().Bytes())
	respBody = appendU16Bytes(respBody, mlkemCT)
	respBody = appendU32Bytes(respBody, leafCert.Raw)

	respDigest := respSignDigest(initBody, respBody)
	respSig, err := privKey.Sign(rand.Reader, respDigest[:], nil)
	if err != nil {
		return nil, nil, err
	}
	respFull := appendU32Bytes(append([]byte(nil), respBody...), respSig)

	aI2R, aR2I, err := deriveSessionKeys(initBody, respBody, ssP384, ssMLKEM)
	clear(ssP384)
	clear(ssMLKEM)
	if err != nil {
		return nil, nil, err
	}

	sess = &aeadSession{
		peerID:     initID,
		peerSerial: pki.FormatSerial(peerCert.SerialNumber),
		rxSID:      respSID,
		txSID:      initSID,
		rxAEAD:     aI2R,
		txAEAD:     aR2I,
		createdAt:  now,
	}
	sess.lastRxNS.Store(now.UnixNano())
	return sess, splitHandshakeChunks(hsID, hsMsgResp, respFull), nil
}

func processHandshakeResp(
	pending *pendingHandshake,
	payload []byte,
	localID uint8,
	caPool *x509.CertPool,
	revoked map[string]struct{},
	now time.Time,
) (*aeadSession, error) {
	if len(payload) < 44 {
		return nil, errBadHandshake
	}
	if payload[0] != hsVersion || payload[3] != 0 {
		return nil, errBadHandshake
	}
	respID := payload[1]
	initID := payload[2]
	if respID != pending.targetPeerID || initID != localID {
		return nil, errBadHandshake
	}
	respSID := binary.BigEndian.Uint32(payload[4:8])
	echoInitSID := binary.BigEndian.Uint32(payload[8:12])
	if respSID == 0 || echoInitSID != pending.initSID {
		return nil, errBadHandshake
	}
	if string(payload[12:28]) != string(pending.initNonce[:]) {
		return nil, errBadHandshake
	}

	respP384Bytes, off, err := readU16Bytes(payload, 44)
	if err != nil {
		return nil, err
	}
	ctBytes, off, err := readU16Bytes(payload, off)
	if err != nil {
		return nil, err
	}
	certDER, off, err := readU32Bytes(payload, off)
	if err != nil {
		return nil, err
	}
	bodyEnd := off
	sig, off, err := readU32Bytes(payload, off)
	if err != nil || off != len(payload) {
		return nil, errBadHandshake
	}
	respBody := payload[:bodyEnd]

	peerCert, peerPub, certNodeID, err := pki.VerifyPeerCert(caPool, certDER, respID)
	if err != nil || certNodeID != respID {
		return nil, fmt.Errorf("transport: resp cert verify failed: %w", err)
	}
	if pki.IsSerialRevoked(peerCert, revoked) {
		return nil, errCertRevoked
	}
	respDigest := respSignDigest(pending.initBody, respBody)
	if err := mldsa.Verify(peerPub, respDigest[:], sig, nil); err != nil {
		return nil, fmt.Errorf("transport: resp signature invalid: %w", err)
	}

	peerP384, err := ecdh.P384().NewPublicKey(respP384Bytes)
	if err != nil {
		return nil, fmt.Errorf("transport: invalid resp P-384 key: %w", err)
	}
	ssP384, err := pending.p384Priv.ECDH(peerP384)
	if err != nil {
		return nil, err
	}
	ssMLKEM, err := pending.mlkemDK.Decapsulate(ctBytes)
	if err != nil {
		return nil, err
	}

	aI2R, aR2I, err := deriveSessionKeys(pending.initBody, respBody, ssP384, ssMLKEM)
	clear(ssP384)
	clear(ssMLKEM)
	if err != nil {
		return nil, err
	}

	sess := &aeadSession{
		peerID:     respID,
		peerSerial: pki.FormatSerial(peerCert.SerialNumber),
		rxSID:      pending.initSID,
		txSID:      respSID,
		rxAEAD:     aR2I,
		txAEAD:     aI2R,
		createdAt:  now,
	}
	sess.lastRxNS.Store(now.UnixNano())
	return sess, nil
}
