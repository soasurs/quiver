// Package transport manages Quiver's post-quantum AEAD-over-UDP peer pool and liveness probing.
package transport

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/pki"
	"github.com/soasurs/quiver/internal/wire"
)

var (
	ErrPeerNotConnected = errors.New("transport: peer not connected")
	ErrPoolClosed       = errors.New("transport: pool closed")
)

const (
	udpBufPoolSize     = 2048
	hsConcurrencyLimit = 8
	hsAttemptTimeout   = 2 * time.Second
	hsRetryDelay       = 600 * time.Millisecond

	linkSlotV4 uint8 = 0
	linkSlotV6 uint8 = 1
)

type peerLinkKey struct {
	peerID uint8
	slot   uint8
}

type underlaySwitchEvent struct {
	peerID  uint8
	oldSlot uint8
	newSlot uint8
}

func slotFromAddr(ap netip.AddrPort) uint8 {
	if ap.IsValid() && ap.Addr().Unmap().Is6() {
		return linkSlotV6
	}
	return linkSlotV4
}

func slotToFamily(slot uint8) string {
	if slot == linkSlotV6 {
		return control.LinkFamilyV6
	}
	return control.LinkFamilyV4
}

func familyToSlot(family string) (uint8, bool) {
	switch family {
	case control.LinkFamilyV4:
		return linkSlotV4, true
	case control.LinkFamilyV6:
		return linkSlotV6, true
	default:
		return 0, false
	}
}

func splitPeerEndpoints(pi control.PeerInfo) (epV4, epV6 string) {
	if pi.Endpoint != "" {
		host, _, err := net.SplitHostPort(pi.Endpoint)
		if err == nil {
			if addr, parseErr := netip.ParseAddr(host); parseErr == nil && addr.Unmap().Is6() {
				epV6 = pi.Endpoint
			} else {
				epV4 = pi.Endpoint
			}
		} else {
			epV4 = pi.Endpoint
		}
	}
	if pi.EndpointV6 != "" {
		epV6 = pi.EndpointV6
	}
	return epV4, epV6
}

// Config configures a node's PeerPool.
type Config struct {
	NodeID         uint8
	ListenAddr     string
	FWMark         int
	CAPEM          []byte
	CertPEM        []byte
	KeyPEM         []byte
	RevokedSerials []string
	ProbeInterval  time.Duration
	ProbeTimeout   time.Duration
	MissLimit      int
	ProbeWindow    time.Duration
	RekeyInterval  time.Duration
	IdleTimeout    time.Duration
	Logger         *slog.Logger
	OnData         func(fromPeer uint8, frame []byte)
	OnDataBatch    func(bufs [][]byte, plainLens []int, fromPeers []uint8, fwdOut *[]TxItem)
	OnLinkChange   func(peerID uint8, up bool)
}

// PeerPool multiplexes authenticated AES-256-GCM peer sessions over a single UDP socket,
// using ML-DSA-65 + P-384 + ML-KEM-1024 hybrid post-quantum handshakes.
type PeerPool struct {
	cfg       Config
	logger    *slog.Logger
	udpConn   *net.UDPConn
	batchConn *udpBatchConn
	caPool    *x509.CertPool
	leafCert  *x509.Certificate
	privKey   *mldsa.PrivateKey

	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	monoBase time.Time

	reassembler *hsReassembler
	rateLimiter *hsRateLimiter
	replayCache *initReplayCache
	recentResps *recentRespCache
	revoked     atomic.Pointer[map[string]struct{}]
	hsSem       chan struct{}
	txBufPool   sync.Pool

	fastPeers [256]atomic.Pointer[aeadSession]
	rxMap     atomic.Pointer[map[uint32]*aeadSession]

	mu              sync.RWMutex
	sessionsByLink  map[peerLinkKey]*aeadSession
	prevByLink      map[peerLinkKey]*aeadSession
	pendingInByLink map[peerLinkKey]*aeadSession
	sessionsByRX    map[uint32]*aeadSession
	trackersByLink  map[peerLinkKey]*probeTracker
	desired         map[uint8]control.PeerInfo
	preferredSlot   map[uint8]int8
	dialers         map[peerLinkKey]context.CancelFunc
	dialerEndpoints map[peerLinkKey]string
	pendingOut      map[uint64]*pendingHandshake
}

// NewPeerPool loads the ML-DSA-65 identity and binds the UDP socket.
func NewPeerPool(cfg Config) (*PeerPool, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:0"
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = 250 * time.Millisecond
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = 3 * cfg.ProbeInterval
	}
	if cfg.MissLimit <= 0 {
		cfg.MissLimit = defaultMissThreshold
	}
	if cfg.ProbeWindow <= 0 {
		cfg.ProbeWindow = defaultWindowDuration
	}
	if cfg.RekeyInterval <= 0 {
		cfg.RekeyInterval = defaultRekeyInterval
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultSessionIdleTimeout
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	revokedSet, err := pki.ParseSerialSet(cfg.RevokedSerials)
	if err != nil {
		return nil, fmt.Errorf("transport: revoked serials: %w", err)
	}
	if revokedSet == nil {
		revokedSet = make(map[string]struct{})
	}
	caPool, leafCert, privKey, err := pki.LoadIdentity(cfg.CAPEM, cfg.CertPEM, cfg.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("transport: identity: %w", err)
	}
	udpConn, err := ListenUDP(cfg.ListenAddr, cfg.FWMark)
	if err != nil {
		return nil, fmt.Errorf("transport: listen UDP %s: %w", cfg.ListenAddr, err)
	}
	batchConn, err := newUDPBatchConn(udpConn, true, true)
	if err != nil {
		_ = udpConn.Close()
		return nil, fmt.Errorf("transport: init UDP batch conn: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	p := &PeerPool{
		cfg:             cfg,
		logger:          logger,
		udpConn:         udpConn,
		batchConn:       batchConn,
		caPool:          caPool,
		leafCert:        leafCert,
		privKey:         privKey,
		ctx:             ctx,
		cancel:          cancel,
		monoBase:        time.Now(),
		reassembler:     newHSReassembler(),
		rateLimiter:     newHSRateLimiter(),
		replayCache:     newInitReplayCache(),
		recentResps:     newRecentRespCache(),
		hsSem:           make(chan struct{}, hsConcurrencyLimit),
		sessionsByLink:  make(map[peerLinkKey]*aeadSession),
		prevByLink:      make(map[peerLinkKey]*aeadSession),
		pendingInByLink: make(map[peerLinkKey]*aeadSession),
		sessionsByRX:    make(map[uint32]*aeadSession),
		trackersByLink:  make(map[peerLinkKey]*probeTracker),
		desired:         make(map[uint8]control.PeerInfo),
		preferredSlot:   make(map[uint8]int8),
		dialers:         make(map[peerLinkKey]context.CancelFunc),
		dialerEndpoints: make(map[peerLinkKey]string),
		pendingOut:      make(map[uint64]*pendingHandshake),
	}
	emptyRX := make(map[uint32]*aeadSession)
	p.rxMap.Store(&emptyRX)
	p.revoked.Store(&revokedSet)
	p.txBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, udpBufPoolSize)
			return &b
		},
	}
	return p, nil
}

// LocalAddr returns the bound UDP address.
func (p *PeerPool) LocalAddr() net.Addr {
	return p.udpConn.LocalAddr()
}

// Start launches the UDP receiver, probe loop, and session maintenance loop.
func (p *PeerPool) Start() {
	p.wg.Go(p.recvLoop)
	p.wg.Go(p.probeLoop)
	p.wg.Go(p.maintenanceLoop)
}

// Close shuts down all peer sessions, dialers, and the underlying UDP socket.
func (p *PeerPool) Close() error {
	p.cancel()
	p.mu.Lock()
	for k, stop := range p.dialers {
		stop()
		delete(p.dialers, k)
	}
	clear(p.dialerEndpoints)
	for k, sess := range p.sessionsByLink {
		sess.closed.Store(true)
		delete(p.sessionsByLink, k)
	}
	for k, sess := range p.prevByLink {
		sess.closed.Store(true)
		delete(p.prevByLink, k)
	}
	for k, sess := range p.pendingInByLink {
		sess.closed.Store(true)
		delete(p.pendingInByLink, k)
	}
	for id := range p.fastPeers {
		p.fastPeers[id].Store(nil)
	}
	clear(p.trackersByLink)
	clear(p.preferredSlot)
	clear(p.sessionsByRX)
	p.publishRXMapLocked()
	clear(p.pendingOut)
	p.mu.Unlock()

	_ = p.udpConn.Close()
	p.wg.Wait()
	return nil
}

func (p *PeerPool) isPeerUpLocked(peerID uint8) bool {
	for _, slot := range [2]uint8{linkSlotV4, linkSlotV6} {
		sess := p.sessionsByLink[peerLinkKey{peerID, slot}]
		if sess != nil && !sess.closed.Load() && sess.tracker != nil && sess.tracker.isUp() {
			return true
		}
	}
	return false
}

func (p *PeerPool) recomputeActivePeerLocked(peerID uint8) (ev underlaySwitchEvent, switched bool) {
	s4 := p.sessionsByLink[peerLinkKey{peerID, linkSlotV4}]
	if s4 != nil && s4.closed.Load() {
		s4 = nil
	}
	s6 := p.sessionsByLink[peerLinkKey{peerID, linkSlotV6}]
	if s6 != nil && s6.closed.Load() {
		s6 = nil
	}
	up4 := s4 != nil && s4.tracker != nil && s4.tracker.isUp()
	up6 := s6 != nil && s6.tracker != nil && s6.tracker.isUp()

	pref, hasPref := p.preferredSlot[peerID]
	if !hasPref {
		pref = -1
	}

	var chosen *aeadSession
	switch {
	case up4 && up6:
		if pref == int8(linkSlotV6) {
			chosen = s6
		} else {
			chosen = s4
		}
	case up4:
		chosen = s4
	case up6:
		chosen = s6
	default:
		if pref == int8(linkSlotV6) && s6 != nil {
			chosen = s6
		} else if s4 != nil {
			chosen = s4
		} else {
			chosen = s6
		}
	}

	old := p.fastPeers[peerID].Load()
	p.fastPeers[peerID].Store(chosen)
	if old != nil && chosen != nil && old.familySlot != chosen.familySlot {
		return underlaySwitchEvent{
			peerID:  peerID,
			oldSlot: old.familySlot,
			newSlot: chosen.familySlot,
		}, true
	}
	return ev, false
}

func (p *PeerPool) logUnderlaySwitch(ev underlaySwitchEvent) {
	p.logger.Info("peer active underlay switched",
		"peer", ev.peerID,
		"old_family", slotToFamily(ev.oldSlot),
		"new_family", slotToFamily(ev.newSlot),
	)
}

func (p *PeerPool) publishRXMapLocked() {
	cp := maps.Clone(p.sessionsByRX)
	p.rxMap.Store(&cp)
}

// BatchSender is a caller-owned, lock-free sender that encrypts frames in place
// and flushes them via batched UDP syscalls (sendmmsg on Linux).
type BatchSender struct {
	pool    *PeerPool
	txState txBatchState
	pkts    [MaxBatchSize][]byte
	addrs   [MaxBatchSize]netip.AddrPort
}

// NewBatchSender creates a dedicated BatchSender for one goroutine.
func (p *PeerPool) NewBatchSender() *BatchSender {
	return &BatchSender{pool: p}
}

// Send encrypts each item in place and transmits in batches of up to MaxBatchSize.
func (s *BatchSender) Send(items []TxItem) error {
	var firstErr error
	p := s.pool
	for start := 0; start < len(items); start += MaxBatchSize {
		end := min(start+MaxBatchSize, len(items))
		k := 0
		var lastTracker *probeTracker
		accTx := 0
		for _, it := range items[start:end] {
			sess := p.fastPeers[it.PeerID].Load()
			if sess == nil || sess.closed.Load() {
				if firstErr == nil {
					firstErr = fmt.Errorf("%w: %d", ErrPeerNotConnected, it.PeerID)
				}
				continue
			}
			ap := sess.remoteAddr.Load()
			if ap == nil || !ap.IsValid() {
				if firstErr == nil {
					firstErr = fmt.Errorf("%w: %d", ErrPeerNotConnected, it.PeerID)
				}
				continue
			}
			pkt, err := sess.encryptInPlace(it.Buf, it.PlainLen)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			s.pkts[k] = pkt
			s.addrs[k] = *ap
			k++
			if sess.tracker != nil {
				if sess.tracker == lastTracker {
					accTx += it.PlainLen
				} else {
					if lastTracker != nil {
						lastTracker.recordTx(accTx)
					}
					lastTracker = sess.tracker
					accTx = it.PlainLen
				}
			}
		}
		if lastTracker != nil {
			lastTracker.recordTx(accTx)
		}
		if k > 0 {
			if err := p.batchConn.WriteBatch(&s.txState, s.pkts[:k], s.addrs[:k]); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// SyncPeers updates the desired peer set, active underlay preferences, and per-family dial loops.
func (p *PeerPool) SyncPeers(peers []control.PeerInfo) {
	nextDesired := make(map[uint8]control.PeerInfo, len(peers))
	for _, pi := range peers {
		if pi.NodeID == 0 || pi.NodeID == p.cfg.NodeID {
			continue
		}
		nextDesired[pi.NodeID] = pi
	}

	var switches []underlaySwitchEvent
	rxDirty := false

	p.mu.Lock()
	p.desired = nextDesired

	for id, pi := range nextDesired {
		if slot, ok := familyToSlot(pi.ActiveFamily); ok {
			p.preferredSlot[id] = int8(slot)
		} else {
			p.preferredSlot[id] = -1
		}
	}

	// Remove peers no longer in desired set.
	for k, stop := range p.dialers {
		if _, ok := nextDesired[k.peerID]; !ok {
			stop()
			delete(p.dialers, k)
			delete(p.dialerEndpoints, k)
		}
	}
	for k, sess := range p.sessionsByLink {
		if _, ok := nextDesired[k.peerID]; !ok {
			sess.closed.Store(true)
			delete(p.sessionsByRX, sess.rxSID)
			delete(p.sessionsByLink, k)
			p.fastPeers[k.peerID].Store(nil)
			rxDirty = true
		}
	}
	for k, prev := range p.prevByLink {
		if _, ok := nextDesired[k.peerID]; !ok {
			prev.closed.Store(true)
			delete(p.sessionsByRX, prev.rxSID)
			delete(p.prevByLink, k)
			rxDirty = true
		}
	}
	for k, pend := range p.pendingInByLink {
		if _, ok := nextDesired[k.peerID]; !ok {
			pend.closed.Store(true)
			delete(p.sessionsByRX, pend.rxSID)
			delete(p.pendingInByLink, k)
			rxDirty = true
		}
	}
	for k := range p.trackersByLink {
		if _, ok := nextDesired[k.peerID]; !ok {
			delete(p.trackersByLink, k)
		}
	}
	for id := range p.preferredSlot {
		if _, ok := nextDesired[id]; !ok {
			delete(p.preferredSlot, id)
		}
	}

	// Reconcile per-family dialers for desired peers.
	for id, pi := range nextDesired {
		var eps [2]string
		if pi.Dial {
			eps[linkSlotV4], eps[linkSlotV6] = splitPeerEndpoints(pi)
		}
		for _, slot := range [2]uint8{linkSlotV4, linkSlotV6} {
			key := peerLinkKey{peerID: id, slot: slot}
			ep := eps[slot]
			if !pi.Dial {
				if stop, running := p.dialers[key]; running {
					stop()
					delete(p.dialers, key)
					delete(p.dialerEndpoints, key)
				}
				continue
			}
			if ep == "" {
				if stop, running := p.dialers[key]; running {
					stop()
					delete(p.dialers, key)
					delete(p.dialerEndpoints, key)
				}
				if sess := p.sessionsByLink[key]; sess != nil {
					sess.closed.Store(true)
					delete(p.sessionsByRX, sess.rxSID)
					delete(p.sessionsByLink, key)
					rxDirty = true
				}
				if prev := p.prevByLink[key]; prev != nil {
					prev.closed.Store(true)
					delete(p.sessionsByRX, prev.rxSID)
					delete(p.prevByLink, key)
					rxDirty = true
				}
				if pend := p.pendingInByLink[key]; pend != nil {
					pend.closed.Store(true)
					delete(p.sessionsByRX, pend.rxSID)
					delete(p.pendingInByLink, key)
					rxDirty = true
				}
				delete(p.trackersByLink, key)
				continue
			}
			if _, ok := p.trackersByLink[key]; !ok {
				p.trackersByLink[key] = newProbeTracker(id, slotToFamily(slot), p.cfg.ProbeWindow, p.cfg.MissLimit)
			}
			if stop, running := p.dialers[key]; running {
				if p.dialerEndpoints[key] == ep {
					continue
				}
				stop()
				delete(p.dialers, key)
				delete(p.dialerEndpoints, key)
			}
			dCtx, dCancel := context.WithCancel(p.ctx)
			p.dialers[key] = dCancel
			p.dialerEndpoints[key] = ep
			peerIDCopy, slotCopy, epCopy := id, slot, ep
			p.wg.Go(func() {
				p.dialLoop(dCtx, peerIDCopy, slotCopy, epCopy)
			})
		}
		if ev, switched := p.recomputeActivePeerLocked(id); switched {
			switches = append(switches, ev)
		}
	}
	if rxDirty {
		p.publishRXMapLocked()
	}
	p.mu.Unlock()

	for _, ev := range switches {
		p.logUnderlaySwitch(ev)
	}
}

// IsPeerUp reports whether peerID has an active session considered healthy by liveness probes.
func (p *PeerPool) IsPeerUp(peerID uint8) bool {
	sess := p.fastPeers[peerID].Load()
	return sess != nil && !sess.closed.Load() && sess.tracker != nil && sess.tracker.isUp()
}

// ActiveFamily returns the currently active underlay address family ("v4" or "v6") for peerID.
func (p *PeerPool) ActiveFamily(peerID uint8) string {
	sess := p.fastPeers[peerID].Load()
	if sess == nil || sess.closed.Load() {
		return ""
	}
	return slotToFamily(sess.familySlot)
}

// ActiveRXSessionID returns the current inbound SessionID for peerID (0 if disconnected).
func (p *PeerPool) ActiveRXSessionID(peerID uint8) uint32 {
	sess := p.fastPeers[peerID].Load()
	if sess == nil || sess.closed.Load() {
		return 0
	}
	return sess.rxSID
}

// SendData encrypts and transmits a pre-encoded Quiver DATA frame over peerID's active AEAD session.
func (p *PeerPool) SendData(peerID uint8, frame []byte) error {
	sess := p.fastPeers[peerID].Load()
	if sess == nil || sess.closed.Load() {
		return fmt.Errorf("%w: %d", ErrPeerNotConnected, peerID)
	}
	if err := p.sendEncrypted(sess, frame); err != nil {
		return err
	}
	if sess.tracker != nil {
		sess.tracker.recordTx(len(frame))
	}
	return nil
}

func (p *PeerPool) sendEncrypted(sess *aeadSession, plaintext []byte) error {
	ap := sess.remoteAddr.Load()
	if ap == nil || !ap.IsValid() {
		return fmt.Errorf("%w: %d", ErrPeerNotConnected, sess.peerID)
	}
	bp := p.txBufPool.Get().(*[]byte)
	pkt, err := sess.encrypt((*bp)[:0], plaintext)
	if err == nil {
		_, err = p.udpConn.WriteToUDPAddrPort(pkt, *ap)
	}
	*bp = (*bp)[:udpBufPoolSize]
	p.txBufPool.Put(bp)
	return err
}

// SnapshotMetrics returns current sliding-window metrics for all tracked peer links.
func (p *PeerPool) SnapshotMetrics() []control.LinkMetrics {
	now := time.Now()
	p.mu.RLock()
	keys := slices.SortedFunc(maps.Keys(p.trackersByLink), func(a, b peerLinkKey) int {
		if a.peerID != b.peerID {
			if a.peerID < b.peerID {
				return -1
			}
			return 1
		}
		if a.slot < b.slot {
			return -1
		}
		if a.slot > b.slot {
			return 1
		}
		return 0
	})
	trackers := make([]*probeTracker, 0, len(keys))
	for _, k := range keys {
		trackers = append(trackers, p.trackersByLink[k])
	}
	p.mu.RUnlock()

	out := make([]control.LinkMetrics, 0, len(trackers))
	for _, tr := range trackers {
		out = append(out, tr.snapshot(now))
	}
	return out
}

func (p *PeerPool) recvLoop() {
	var rxBufs [MaxBatchSize][]byte
	if !p.batchConn.UsesExternalRxBufs() {
		for i := range rxBufs {
			rxBufs[i] = make([]byte, PacketBufSize)
		}
	}
	var rxSizes [MaxBatchSize]int
	var rxAddrs [MaxBatchSize]netip.AddrPort
	var rxState rxBatchState
	var respBuf [wire.ProbeFrameSize]byte

	fwdSender := p.NewBatchSender()
	dataBufs := make([][]byte, 0, MaxBatchSize)
	dataLens := make([]int, 0, MaxBatchSize)
	dataPeers := make([]uint8, 0, MaxBatchSize)
	fwdItems := make([]TxItem, 0, MaxBatchSize)

	for {
		n, err := p.batchConn.ReadBatch(&rxState, rxBufs[:], rxSizes[:], rxAddrs[:])
		if err != nil {
			if p.ctx.Err() != nil {
				return
			}
			p.logger.Debug("UDP read batch error", "err", err)
			continue
		}

		batchNow := time.Now()
		batchNowNS := batchNow.UnixNano()
		dataBufs = dataBufs[:0]
		dataLens = dataLens[:0]
		dataPeers = dataPeers[:0]
		fwdItems = fwdItems[:0]
		rxLookup := *p.rxMap.Load()

		var lastSID uint32
		var lastSess *aeadSession
		accRx := 0

		for i := range n {
			pktLen := rxSizes[i]
			if pktLen < 4 {
				continue
			}
			remoteAddr := normalizeAddrPort(rxAddrs[i])
			pkt := rxBufs[i][:pktLen]
			sid := binary.BigEndian.Uint32(pkt[0:4])
			if sid == 0 {
				p.handleHandshakeChunk(remoteAddr, bytes.Clone(pkt))
				continue
			}

			var sess *aeadSession
			if sid == lastSID && lastSess != nil {
				sess = lastSess
			} else {
				sess = rxLookup[sid]
			}
			if sess == nil {
				continue
			}
			plain, err := sess.decryptInPlace(pkt)
			if err != nil {
				continue
			}
			// WireGuard-style key confirmation: promote pending inbound session on first authenticated packet.
			if sess.pendingIn.Load() {
				p.promotePendingInbound(sess, remoteAddr)
				rxLookup = *p.rxMap.Load()
				lastSID = 0
			}
			// Authenticated NAT roaming update (constrained to the session's address family).
			if slotFromAddr(remoteAddr) == sess.familySlot {
				curAddr := sess.remoteAddr.Load()
				if curAddr == nil || *curAddr != remoteAddr {
					sess.remoteAddr.Store(new(remoteAddr))
				}
			}
			if sess == lastSess {
				accRx += len(plain)
			} else {
				if lastSess != nil {
					lastSess.lastRxNS.Store(batchNowNS)
					if lastSess.tracker != nil && accRx > 0 {
						lastSess.tracker.recordRx(accRx)
					}
				}
				lastSess = sess
				lastSID = sid
				accRx = len(plain)
			}

			typ, err := wire.FrameType(plain)
			if err != nil {
				continue
			}
			switch typ {
			case wire.FrameData:
				if p.cfg.OnDataBatch != nil {
					dataBufs = append(dataBufs, rxBufs[i])
					dataLens = append(dataLens, len(plain))
					dataPeers = append(dataPeers, sess.peerID)
				} else if p.cfg.OnData != nil {
					p.cfg.OnData(sess.peerID, plain)
				}
			case wire.FrameProbeReq:
				if sess.closed.Load() {
					continue
				}
				_, seq, sendNS, err := wire.DecodeProbe(plain)
				if err != nil {
					continue
				}
				rn, err := wire.EncodeProbe(respBuf[:], wire.FrameProbeResp, seq, sendNS)
				if err == nil {
					_ = p.sendEncrypted(sess, respBuf[:rn])
				}
			case wire.FrameProbeResp:
				_, seq, sendNS, err := wire.DecodeProbe(plain)
				if err != nil {
					continue
				}
				rttMs := float64(time.Since(p.monoBase).Nanoseconds()-sendNS) / 1e6
				if rttMs < 0 {
					rttMs = 0
				}
				if sess.tracker != nil {
					if flippedUp := sess.tracker.recordReply(seq, batchNow, rttMs); flippedUp {
						p.mu.Lock()
						ev, switched := p.recomputeActivePeerLocked(sess.peerID)
						aggUp := p.isPeerUpLocked(sess.peerID)
						p.mu.Unlock()
						if switched {
							p.logUnderlaySwitch(ev)
						}
						if p.cfg.OnLinkChange != nil {
							p.cfg.OnLinkChange(sess.peerID, aggUp)
						}
					}
				}
			}
		}

		if lastSess != nil {
			lastSess.lastRxNS.Store(batchNowNS)
			if lastSess.tracker != nil && accRx > 0 {
				lastSess.tracker.recordRx(accRx)
			}
		}

		if len(dataBufs) > 0 && p.cfg.OnDataBatch != nil {
			p.cfg.OnDataBatch(dataBufs, dataLens, dataPeers, &fwdItems)
			if len(fwdItems) > 0 {
				_ = fwdSender.Send(fwdItems)
			}
		}
	}
}

// SetRevokedSerials replaces the active certificate serial revocation list and
// immediately tears down any live sessions whose peer certificate is revoked.
func (p *PeerPool) SetRevokedSerials(serials []string) error {
	set, err := pki.ParseSerialSet(serials)
	if err != nil {
		return err
	}
	if set == nil {
		set = make(map[string]struct{})
	}
	p.revoked.Store(&set)
	if len(set) == 0 {
		return nil
	}

	var switches []underlaySwitchEvent
	rxDirty := false
	p.mu.Lock()
	for k, sess := range p.sessionsByLink {
		if _, hit := set[sess.peerSerial]; hit {
			sess.closed.Store(true)
			delete(p.sessionsByRX, sess.rxSID)
			delete(p.sessionsByLink, k)
			if tr := p.trackersByLink[k]; tr != nil {
				tr.setConnected(false)
			}
			if ev, switched := p.recomputeActivePeerLocked(k.peerID); switched {
				switches = append(switches, ev)
			}
			rxDirty = true
		}
	}
	for k, prev := range p.prevByLink {
		if _, hit := set[prev.peerSerial]; hit {
			prev.closed.Store(true)
			delete(p.sessionsByRX, prev.rxSID)
			delete(p.prevByLink, k)
			rxDirty = true
		}
	}
	for k, pend := range p.pendingInByLink {
		if _, hit := set[pend.peerSerial]; hit {
			pend.closed.Store(true)
			delete(p.sessionsByRX, pend.rxSID)
			delete(p.pendingInByLink, k)
			rxDirty = true
		}
	}
	if rxDirty {
		p.publishRXMapLocked()
	}
	p.mu.Unlock()

	for _, ev := range switches {
		p.logUnderlaySwitch(ev)
	}
	return nil
}

func (p *PeerPool) handleHandshakeChunk(remoteAddr netip.AddrPort, pkt []byte) {
	msgType, hsID, full, ok := p.reassembler.add(remoteAddr, pkt, time.Now())
	if !ok {
		return
	}

	select {
	case p.hsSem <- struct{}{}:
		p.wg.Go(func() {
			defer func() { <-p.hsSem }()
			switch msgType {
			case hsMsgInit:
				p.processInboundInit(remoteAddr, hsID, full)
			case hsMsgResp:
				p.processInboundResp(remoteAddr, hsID, full)
			}
		})
	default:
		p.logger.Debug("dropping handshake under load", "from", remoteAddr.String())
	}
}

// UpdateIdentity validates and hot-swaps the CA pool, leaf certificate, and private key
// used for future handshakes without interrupting active sessions.
func (p *PeerPool) UpdateIdentity(caPEM, certPEM, keyPEM []byte) error {
	caPool, leafCert, privKey, err := pki.LoadIdentity(caPEM, certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("transport: update identity: %w", err)
	}
	p.mu.Lock()
	p.caPool = caPool
	p.leafCert = leafCert
	p.privKey = privKey
	p.mu.Unlock()
	return nil
}

func (p *PeerPool) identity() (*x509.CertPool, *x509.Certificate, *mldsa.PrivateKey) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.caPool, p.leafCert, p.privKey
}

func (p *PeerPool) processInboundInit(remoteAddr netip.AddrPort, hsID uint64, payload []byte) {
	allowPeer := func(peerID uint8) bool {
		p.mu.RLock()
		defer p.mu.RUnlock()
		if len(p.desired) == 0 {
			return false
		}
		_, ok := p.desired[peerID]
		return ok
	}
	now := time.Now()
	if !p.rateLimiter.allow(remoteAddr.Addr().Unmap(), now) {
		p.logger.Debug("rate-limiting handshake init", "from", remoteAddr.String())
		return
	}
	caPool, leafCert, privKey := p.identity()
	sess, respChunks, err := processHandshakeInit(
		hsID,
		payload,
		p.cfg.NodeID,
		caPool,
		leafCert,
		privKey,
		p.replayCache,
		*p.revoked.Load(),
		allowPeer,
		now,
	)
	if err != nil {
		if errors.Is(err, errInitReplayed) {
			if initID, nonce, ok := extractInitKey(payload); ok {
				if cached, hit := p.recentResps.get(initID, nonce, remoteAddr, now); hit {
					for _, chunk := range cached {
						_, _ = p.udpConn.WriteToUDPAddrPort(chunk, remoteAddr)
					}
					return
				}
			}
		}
		p.logger.Debug("rejected inbound handshake init", "from", remoteAddr.String(), "err", err)
		return
	}
	if initID, nonce, ok := extractInitKey(payload); ok {
		p.recentResps.put(initID, nonce, remoteAddr, respChunks, now)
	}
	sess.remoteAddr.Store(new(remoteAddr))
	p.installInboundSession(sess, remoteAddr)
	for _, chunk := range respChunks {
		_, _ = p.udpConn.WriteToUDPAddrPort(chunk, remoteAddr)
	}
}

func (p *PeerPool) processInboundResp(remoteAddr netip.AddrPort, hsID uint64, payload []byte) {
	p.mu.Lock()
	pending := p.pendingOut[hsID]
	if pending != nil {
		delete(p.pendingOut, hsID)
	}
	p.mu.Unlock()
	if pending == nil {
		return
	}
	caPool, _, _ := p.identity()
	sess, err := processHandshakeResp(pending, payload, p.cfg.NodeID, caPool, *p.revoked.Load(), time.Now())
	if err != nil {
		p.logger.Debug("rejected inbound handshake resp", "from", remoteAddr.String(), "peer", pending.targetPeerID, "err", err)
		return
	}
	sess.remoteAddr.Store(new(remoteAddr))
	select {
	case pending.done <- sess:
	default:
	}
}

func (p *PeerPool) installInboundSession(sess *aeadSession, remoteAddr netip.AddrPort) {
	sess.familySlot = slotFromAddr(remoteAddr)
	key := peerLinkKey{peerID: sess.peerID, slot: sess.familySlot}

	p.mu.Lock()
	tr, ok := p.trackersByLink[key]
	if !ok {
		tr = newProbeTracker(sess.peerID, slotToFamily(sess.familySlot), p.cfg.ProbeWindow, p.cfg.MissLimit)
		p.trackersByLink[key] = tr
	}
	sess.tracker = tr

	if p.sessionsByLink[key] == nil {
		p.sessionsByLink[key] = sess
		p.sessionsByRX[sess.rxSID] = sess
		p.publishRXMapLocked()
		ev, switched := p.recomputeActivePeerLocked(sess.peerID)
		aggUp := p.isPeerUpLocked(sess.peerID)
		p.mu.Unlock()

		flipped := tr.setConnected(true)
		if flipped {
			p.mu.Lock()
			ev, switched = p.recomputeActivePeerLocked(sess.peerID)
			aggUp = p.isPeerUpLocked(sess.peerID)
			p.mu.Unlock()
		}
		if switched {
			p.logUnderlaySwitch(ev)
		}
		p.logger.Info("peer session established", "peer", sess.peerID, "family", slotToFamily(sess.familySlot), "dir", "inbound", "remote", remoteAddr.String(), "rx_sid", sess.rxSID)
		if flipped && p.cfg.OnLinkChange != nil {
			p.cfg.OnLinkChange(sess.peerID, aggUp)
		}
		return
	}

	if oldPend := p.pendingInByLink[key]; oldPend != nil {
		oldPend.closed.Store(true)
		delete(p.sessionsByRX, oldPend.rxSID)
	}
	sess.pendingIn.Store(true)
	p.pendingInByLink[key] = sess
	p.sessionsByRX[sess.rxSID] = sess
	p.publishRXMapLocked()
	p.mu.Unlock()

	p.logger.Debug("pending inbound session staged", "peer", sess.peerID, "family", slotToFamily(sess.familySlot), "remote", remoteAddr.String(), "rx_sid", sess.rxSID)
}

func (p *PeerPool) promotePendingInbound(sess *aeadSession, remoteAddr netip.AddrPort) {
	key := peerLinkKey{peerID: sess.peerID, slot: sess.familySlot}

	p.mu.Lock()
	if sess.closed.Load() || p.pendingInByLink[key] != sess {
		p.mu.Unlock()
		return
	}
	delete(p.pendingInByLink, key)
	sess.pendingIn.Store(false)

	tr := p.trackersByLink[key]
	if tr == nil {
		tr = newProbeTracker(sess.peerID, slotToFamily(sess.familySlot), p.cfg.ProbeWindow, p.cfg.MissLimit)
		p.trackersByLink[key] = tr
	}
	sess.tracker = tr

	if oldPrev := p.prevByLink[key]; oldPrev != nil {
		oldPrev.closed.Store(true)
		delete(p.sessionsByRX, oldPrev.rxSID)
	}
	if cur := p.sessionsByLink[key]; cur != nil && cur != sess {
		cur.demotedAt.Store(time.Now().UnixNano())
		p.prevByLink[key] = cur
	}
	p.sessionsByLink[key] = sess
	p.publishRXMapLocked()
	p.mu.Unlock()

	flipped := tr.setConnected(true)
	p.mu.Lock()
	ev, switched := p.recomputeActivePeerLocked(sess.peerID)
	aggUp := p.isPeerUpLocked(sess.peerID)
	p.mu.Unlock()
	if switched {
		p.logUnderlaySwitch(ev)
	}
	p.logger.Info("peer session established", "peer", sess.peerID, "family", slotToFamily(sess.familySlot), "dir", "inbound", "remote", remoteAddr.String(), "rx_sid", sess.rxSID)
	if flipped && p.cfg.OnLinkChange != nil {
		p.cfg.OnLinkChange(sess.peerID, aggUp)
	}
}

func (p *PeerPool) installOutboundSession(sess *aeadSession, remoteAddr netip.AddrPort) {
	key := peerLinkKey{peerID: sess.peerID, slot: sess.familySlot}

	p.mu.Lock()
	tr, ok := p.trackersByLink[key]
	if !ok {
		tr = newProbeTracker(sess.peerID, slotToFamily(sess.familySlot), p.cfg.ProbeWindow, p.cfg.MissLimit)
		p.trackersByLink[key] = tr
	}
	sess.tracker = tr

	if oldPrev := p.prevByLink[key]; oldPrev != nil {
		oldPrev.closed.Store(true)
		delete(p.sessionsByRX, oldPrev.rxSID)
	}
	if cur := p.sessionsByLink[key]; cur != nil {
		cur.demotedAt.Store(time.Now().UnixNano())
		p.prevByLink[key] = cur
	}
	p.sessionsByLink[key] = sess
	p.sessionsByRX[sess.rxSID] = sess
	p.publishRXMapLocked()
	p.mu.Unlock()

	flipped := tr.setConnected(true)
	p.mu.Lock()
	ev, switched := p.recomputeActivePeerLocked(sess.peerID)
	aggUp := p.isPeerUpLocked(sess.peerID)
	p.mu.Unlock()
	if switched {
		p.logUnderlaySwitch(ev)
	}
	p.logger.Info("peer session established", "peer", sess.peerID, "family", slotToFamily(sess.familySlot), "dir", "outbound", "remote", remoteAddr.String(), "rx_sid", sess.rxSID)
	if flipped && p.cfg.OnLinkChange != nil {
		p.cfg.OnLinkChange(sess.peerID, aggUp)
	}
}

func (p *PeerPool) dialLoop(ctx context.Context, peerID uint8, slot uint8, endpoint string) {
	backoff := 250 * time.Millisecond
	const maxBackoff = 10 * time.Second
	key := peerLinkKey{peerID: peerID, slot: slot}
	network := "udp4"
	if slot == linkSlotV6 {
		network = "udp6"
	}

	for {
		if ctx.Err() != nil {
			return
		}
		p.mu.RLock()
		sess := p.sessionsByLink[key]
		tr := p.trackersByLink[key]
		p.mu.RUnlock()

		needHandshake := sess == nil || tr == nil || !tr.isUp() ||
			time.Since(sess.createdAt) >= p.cfg.RekeyInterval ||
			sess.txCounter.Load() >= maxPacketsPerKey/2

		if !needHandshake {
			wait := min(200*time.Millisecond, p.cfg.RekeyInterval/4)
			if wait <= 0 {
				wait = 50 * time.Millisecond
			}
			if !sleepCtx(ctx, wait) {
				return
			}
			continue
		}

		udpAddr, err := net.ResolveUDPAddr(network, endpoint)
		if err != nil {
			p.logger.Warn("resolve peer endpoint failed", "peer", peerID, "family", slotToFamily(slot), "endpoint", endpoint, "err", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		remoteAP := normalizeAddrPort(udpAddr.AddrPort())

		newSess, err := p.performHandshake(ctx, peerID, remoteAP)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			p.logger.Debug("handshake peer failed", "peer", peerID, "family", slotToFamily(slot), "endpoint", endpoint, "err", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}

		backoff = 250 * time.Millisecond
		newSess.familySlot = slot
		p.installOutboundSession(newSess, remoteAP)
		// Send an immediate probe so RTT/liveness converges without waiting for the next tick.
		p.sendProbe(newSess, time.Now())
	}
}

func (p *PeerPool) performHandshake(ctx context.Context, peerID uint8, remoteAP netip.AddrPort) (*aeadSession, error) {
	_, leafCert, privKey := p.identity()
	pending, err := buildHandshakeInit(p.cfg.NodeID, peerID, leafCert, privKey, time.Now())
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	p.pendingOut[pending.hsID] = pending
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pendingOut, pending.hsID)
		p.mu.Unlock()
	}()

	sendChunks := func() {
		for _, chunk := range pending.rawChunks {
			_, _ = p.udpConn.WriteToUDPAddrPort(chunk, remoteAP)
		}
	}
	sendChunks()

	retryTimer := time.NewTimer(hsRetryDelay)
	defer retryTimer.Stop()
	timeoutTimer := time.NewTimer(hsAttemptTimeout)
	defer timeoutTimer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case sess := <-pending.done:
			return sess, nil
		case <-retryTimer.C:
			sendChunks()
		case <-timeoutTimer.C:
			return nil, errors.New("handshake timeout")
		}
	}
}

func (p *PeerPool) sendProbe(sess *aeadSession, now time.Time) {
	seq, flippedDown := sess.tracker.nextProbe(now, p.cfg.ProbeTimeout)
	if flippedDown {
		p.mu.Lock()
		ev, switched := p.recomputeActivePeerLocked(sess.peerID)
		aggUp := p.isPeerUpLocked(sess.peerID)
		p.mu.Unlock()
		p.logger.Info("peer link probe timed out", "peer", sess.peerID, "family", slotToFamily(sess.familySlot), "peer_up", aggUp)
		if switched {
			p.logUnderlaySwitch(ev)
		}
		if p.cfg.OnLinkChange != nil {
			p.cfg.OnLinkChange(sess.peerID, aggUp)
		}
	}
	var reqBuf [wire.ProbeFrameSize]byte
	n, err := wire.EncodeProbe(reqBuf[:], wire.FrameProbeReq, seq, time.Since(p.monoBase).Nanoseconds())
	if err == nil {
		_ = p.sendEncrypted(sess, reqBuf[:n])
	}
}

func (p *PeerPool) probeLoop() {
	ticker := time.NewTicker(p.cfg.ProbeInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			return
		case now := <-ticker.C:
			p.mu.RLock()
			list := make([]*aeadSession, 0, len(p.sessionsByLink))
			for _, sess := range p.sessionsByLink {
				list = append(list, sess)
			}
			p.mu.RUnlock()
			for _, sess := range list {
				p.sendProbe(sess, now)
			}
		}
	}
}

func (p *PeerPool) maintenanceLoop() {
	interval := min(max(p.cfg.RekeyInterval/2, 200*time.Millisecond), 5*time.Second)
	if p.cfg.IdleTimeout > 0 {
		interval = min(interval, max(p.cfg.IdleTimeout/4, 100*time.Millisecond))
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			return
		case now := <-ticker.C:
			p.reassembler.prune(now)
			p.rateLimiter.prune(now)
			p.replayCache.prune(now)
			p.recentResps.prune(now)

			grace := min(defaultRekeyGrace, max(p.cfg.RekeyInterval, 200*time.Millisecond))
			idleCutoff := now.Add(-p.cfg.IdleTimeout).UnixNano()

			type droppedLink struct {
				peerID uint8
				slot   uint8
				aggUp  bool
			}
			var dropped []droppedLink
			var switches []underlaySwitchEvent
			rxDirty := false
			p.mu.Lock()
			for k, pend := range p.pendingInByLink {
				if now.Sub(pend.createdAt) >= pendingInTTL {
					pend.closed.Store(true)
					delete(p.sessionsByRX, pend.rxSID)
					delete(p.pendingInByLink, k)
					rxDirty = true
				}
			}
			for k, prev := range p.prevByLink {
				if p.sessionsByLink[k] == nil || now.UnixNano()-prev.demotedAt.Load() >= int64(grace) {
					prev.closed.Store(true)
					delete(p.sessionsByRX, prev.rxSID)
					delete(p.prevByLink, k)
					rxDirty = true
				}
			}
			for k, cur := range p.sessionsByLink {
				if cur.lastRxNS.Load() < idleCutoff {
					if _, dialing := p.dialers[k]; !dialing {
						cur.closed.Store(true)
						delete(p.sessionsByRX, cur.rxSID)
						delete(p.sessionsByLink, k)
						rxDirty = true
						if prev := p.prevByLink[k]; prev != nil {
							prev.closed.Store(true)
							delete(p.sessionsByRX, prev.rxSID)
							delete(p.prevByLink, k)
						}
						if tr := p.trackersByLink[k]; tr != nil && tr.setConnected(false) {
							ev, switched := p.recomputeActivePeerLocked(k.peerID)
							if switched {
								switches = append(switches, ev)
							}
							dropped = append(dropped, droppedLink{
								peerID: k.peerID,
								slot:   k.slot,
								aggUp:  p.isPeerUpLocked(k.peerID),
							})
						} else {
							ev, switched := p.recomputeActivePeerLocked(k.peerID)
							if switched {
								switches = append(switches, ev)
							}
						}
					}
				}
			}
			if rxDirty {
				p.publishRXMapLocked()
			}
			p.mu.Unlock()

			for _, ev := range switches {
				p.logUnderlaySwitch(ev)
			}
			for _, d := range dropped {
				p.logger.Info("peer session expired (idle)", "peer", d.peerID, "family", slotToFamily(d.slot), "peer_up", d.aggUp)
				if p.cfg.OnLinkChange != nil {
					p.cfg.OnLinkChange(d.peerID, d.aggUp)
				}
			}
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
