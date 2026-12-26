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
)

// Config configures a node's PeerPool.
type Config struct {
	NodeID        uint8
	ListenAddr    string
	FWMark        int
	CAPEM         []byte
	CertPEM       []byte
	KeyPEM        []byte
	ProbeInterval time.Duration
	ProbeTimeout  time.Duration
	MissLimit     int
	ProbeWindow   time.Duration
	RekeyInterval time.Duration
	IdleTimeout   time.Duration
	Logger        *slog.Logger
	OnData        func(fromPeer uint8, frame []byte)
	OnDataBatch   func(bufs [][]byte, plainLens []int, fromPeers []uint8, fwdOut *[]TxItem)
	OnLinkChange  func(peerID uint8, up bool)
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

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	reassembler *hsReassembler
	replayCache *initReplayCache
	recentResps *recentRespCache
	hsSem       chan struct{}
	txBufPool   sync.Pool

	fastPeers    [256]atomic.Pointer[aeadSession]
	fastTrackers [256]atomic.Pointer[probeTracker]
	rxMap        atomic.Pointer[map[uint32]*aeadSession]

	mu              sync.RWMutex
	sessionsByPeer  map[uint8]*aeadSession
	prevByPeer      map[uint8]*aeadSession
	pendingInByPeer map[uint8]*aeadSession
	sessionsByRX    map[uint32]*aeadSession
	trackers        map[uint8]*probeTracker
	desired         map[uint8]control.PeerInfo
	dialers         map[uint8]context.CancelFunc
	pendingOut      map[uint64]*pendingHandshake
}

// NewPeerPool loads the ML-DSA-65 identity and binds the UDP socket.
func NewPeerPool(cfg Config) (*PeerPool, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:0"
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = 500 * time.Millisecond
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

	caPool, leafCert, privKey, err := pki.LoadIdentity(cfg.CAPEM, cfg.CertPEM, cfg.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("transport: identity: %w", err)
	}
	udpConn, err := ListenUDP(cfg.ListenAddr, cfg.FWMark)
	if err != nil {
		return nil, fmt.Errorf("transport: listen UDP %s: %w", cfg.ListenAddr, err)
	}
	batchConn, err := newUDPBatchConn(udpConn)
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
		reassembler:     newHSReassembler(),
		replayCache:     newInitReplayCache(),
		recentResps:     newRecentRespCache(),
		hsSem:           make(chan struct{}, hsConcurrencyLimit),
		sessionsByPeer:  make(map[uint8]*aeadSession),
		prevByPeer:      make(map[uint8]*aeadSession),
		pendingInByPeer: make(map[uint8]*aeadSession),
		sessionsByRX:    make(map[uint32]*aeadSession),
		trackers:        make(map[uint8]*probeTracker),
		desired:         make(map[uint8]control.PeerInfo),
		dialers:         make(map[uint8]context.CancelFunc),
		pendingOut:      make(map[uint64]*pendingHandshake),
	}
	emptyRX := make(map[uint32]*aeadSession)
	p.rxMap.Store(&emptyRX)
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
	for id, stop := range p.dialers {
		stop()
		delete(p.dialers, id)
	}
	for id, sess := range p.sessionsByPeer {
		sess.closed.Store(true)
		delete(p.sessionsByPeer, id)
	}
	for id, sess := range p.prevByPeer {
		sess.closed.Store(true)
		delete(p.prevByPeer, id)
	}
	for id, sess := range p.pendingInByPeer {
		sess.closed.Store(true)
		delete(p.pendingInByPeer, id)
	}
	for id := range p.fastPeers {
		p.fastPeers[id].Store(nil)
		p.fastTrackers[id].Store(nil)
	}
	clear(p.sessionsByRX)
	p.publishRXMapLocked()
	clear(p.pendingOut)
	p.mu.Unlock()

	_ = p.udpConn.Close()
	p.wg.Wait()
	return nil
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
				sess.tracker.recordTx(it.PlainLen)
			}
		}
		if k > 0 {
			if err := p.batchConn.WriteBatch(&s.txState, s.pkts[:k], s.addrs[:k]); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// SyncPeers updates the desired peer set and starts/stops outbound dial loops accordingly.
func (p *PeerPool) SyncPeers(peers []control.PeerInfo) {
	nextDesired := make(map[uint8]control.PeerInfo, len(peers))
	for _, pi := range peers {
		if pi.NodeID == 0 || pi.NodeID == p.cfg.NodeID {
			continue
		}
		nextDesired[pi.NodeID] = pi
	}

	p.mu.Lock()
	p.desired = nextDesired
	for id := range nextDesired {
		if _, ok := p.trackers[id]; !ok {
			tr := newProbeTracker(id, p.cfg.ProbeWindow, p.cfg.MissLimit)
			p.trackers[id] = tr
			p.fastTrackers[id].Store(tr)
		}
	}
	for id, stop := range p.dialers {
		pi, ok := nextDesired[id]
		if !ok || !pi.Dial || pi.Endpoint == "" {
			stop()
			delete(p.dialers, id)
		}
	}
	for id, sess := range p.sessionsByPeer {
		if _, ok := nextDesired[id]; !ok {
			sess.closed.Store(true)
			delete(p.sessionsByRX, sess.rxSID)
			delete(p.sessionsByPeer, id)
			p.fastPeers[id].Store(nil)
			if prev := p.prevByPeer[id]; prev != nil {
				prev.closed.Store(true)
				delete(p.sessionsByRX, prev.rxSID)
				delete(p.prevByPeer, id)
			}
			if pend := p.pendingInByPeer[id]; pend != nil {
				pend.closed.Store(true)
				delete(p.sessionsByRX, pend.rxSID)
				delete(p.pendingInByPeer, id)
			}
			if tr := p.trackers[id]; tr != nil {
				tr.setConnected(false)
			}
		}
	}
	for id, pend := range p.pendingInByPeer {
		if _, ok := nextDesired[id]; !ok {
			pend.closed.Store(true)
			delete(p.sessionsByRX, pend.rxSID)
			delete(p.pendingInByPeer, id)
		}
	}
	p.publishRXMapLocked()
	for id, pi := range nextDesired {
		if !pi.Dial || pi.Endpoint == "" {
			continue
		}
		if _, running := p.dialers[id]; running {
			continue
		}
		dCtx, dCancel := context.WithCancel(p.ctx)
		p.dialers[id] = dCancel
		peerCopy := pi
		p.wg.Go(func() {
			p.dialLoop(dCtx, peerCopy)
		})
	}
	p.mu.Unlock()
}

// IsPeerUp reports whether peerID has an active session considered healthy by liveness probes.
func (p *PeerPool) IsPeerUp(peerID uint8) bool {
	sess := p.fastPeers[peerID].Load()
	tr := p.fastTrackers[peerID].Load()
	if sess == nil || tr == nil {
		return false
	}
	return tr.isUp()
}

// ActiveRXSessionID returns the current inbound SessionID for peerID (0 if disconnected).
func (p *PeerPool) ActiveRXSessionID(peerID uint8) uint32 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if sess := p.sessionsByPeer[peerID]; sess != nil {
		return sess.rxSID
	}
	return 0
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

// SnapshotMetrics returns current sliding-window metrics for all tracked peers.
func (p *PeerPool) SnapshotMetrics() []control.LinkMetrics {
	now := time.Now()
	p.mu.RLock()
	ids := slices.Sorted(maps.Keys(p.trackers))
	trackers := make([]*probeTracker, 0, len(ids))
	for _, id := range ids {
		trackers = append(trackers, p.trackers[id])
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
	for i := range rxBufs {
		rxBufs[i] = make([]byte, PacketBufSize)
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

		dataBufs = dataBufs[:0]
		dataLens = dataLens[:0]
		dataPeers = dataPeers[:0]
		fwdItems = fwdItems[:0]
		rxLookup := *p.rxMap.Load()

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

			sess := rxLookup[sid]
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
			}
			// Authenticated NAT roaming update.
			curAddr := sess.remoteAddr.Load()
			if curAddr == nil || *curAddr != remoteAddr {
				sess.remoteAddr.Store(new(remoteAddr))
			}
			if sess.tracker != nil {
				sess.tracker.recordRx(len(plain))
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
				rttMs := float64(time.Now().UnixNano()-sendNS) / 1e6
				if rttMs < 0 {
					rttMs = 0
				}
				if sess.tracker != nil {
					if flippedUp := sess.tracker.recordReply(seq, time.Now(), rttMs); flippedUp && p.cfg.OnLinkChange != nil {
						p.cfg.OnLinkChange(sess.peerID, true)
					}
				}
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

func (p *PeerPool) handleHandshakeChunk(remoteAddr netip.AddrPort, pkt []byte) {
	msgType, hsID, full, ok := p.reassembler.add(remoteAddr.String(), pkt, time.Now())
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
	sess, respChunks, err := processHandshakeInit(
		hsID,
		payload,
		p.cfg.NodeID,
		p.caPool,
		p.leafCert,
		p.privKey,
		p.replayCache,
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
	sess, err := processHandshakeResp(pending, payload, p.cfg.NodeID, p.caPool, time.Now())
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
	p.mu.Lock()
	tr, ok := p.trackers[sess.peerID]
	if !ok {
		tr = newProbeTracker(sess.peerID, p.cfg.ProbeWindow, p.cfg.MissLimit)
		p.trackers[sess.peerID] = tr
		p.fastTrackers[sess.peerID].Store(tr)
	}
	sess.tracker = tr

	if p.sessionsByPeer[sess.peerID] == nil {
		p.sessionsByPeer[sess.peerID] = sess
		p.sessionsByRX[sess.rxSID] = sess
		p.publishRXMapLocked()
		p.fastPeers[sess.peerID].Store(sess)
		p.mu.Unlock()

		flipped := tr.setConnected(true)
		p.logger.Info("peer session established", "peer", sess.peerID, "dir", "inbound", "remote", remoteAddr.String(), "rx_sid", sess.rxSID)
		if flipped && p.cfg.OnLinkChange != nil {
			p.cfg.OnLinkChange(sess.peerID, true)
		}
		return
	}

	if oldPend := p.pendingInByPeer[sess.peerID]; oldPend != nil {
		oldPend.closed.Store(true)
		delete(p.sessionsByRX, oldPend.rxSID)
	}
	sess.pendingIn.Store(true)
	p.pendingInByPeer[sess.peerID] = sess
	p.sessionsByRX[sess.rxSID] = sess
	p.publishRXMapLocked()
	p.mu.Unlock()

	p.logger.Debug("pending inbound session staged", "peer", sess.peerID, "remote", remoteAddr.String(), "rx_sid", sess.rxSID)
}

func (p *PeerPool) promotePendingInbound(sess *aeadSession, remoteAddr netip.AddrPort) {
	p.mu.Lock()
	if sess.closed.Load() || p.pendingInByPeer[sess.peerID] != sess {
		p.mu.Unlock()
		return
	}
	delete(p.pendingInByPeer, sess.peerID)
	sess.pendingIn.Store(false)

	tr := p.trackers[sess.peerID]
	if tr == nil {
		tr = newProbeTracker(sess.peerID, p.cfg.ProbeWindow, p.cfg.MissLimit)
		p.trackers[sess.peerID] = tr
		p.fastTrackers[sess.peerID].Store(tr)
	}
	sess.tracker = tr

	if oldPrev := p.prevByPeer[sess.peerID]; oldPrev != nil {
		oldPrev.closed.Store(true)
		delete(p.sessionsByRX, oldPrev.rxSID)
	}
	if cur := p.sessionsByPeer[sess.peerID]; cur != nil && cur != sess {
		cur.demotedAt.Store(time.Now().UnixNano())
		p.prevByPeer[sess.peerID] = cur
	}
	p.sessionsByPeer[sess.peerID] = sess
	p.publishRXMapLocked()
	p.fastPeers[sess.peerID].Store(sess)
	p.mu.Unlock()

	flipped := tr.setConnected(true)
	p.logger.Info("peer session established", "peer", sess.peerID, "dir", "inbound", "remote", remoteAddr.String(), "rx_sid", sess.rxSID)
	if flipped && p.cfg.OnLinkChange != nil {
		p.cfg.OnLinkChange(sess.peerID, true)
	}
}

func (p *PeerPool) installOutboundSession(sess *aeadSession, remoteAddr netip.AddrPort) {
	p.mu.Lock()
	tr, ok := p.trackers[sess.peerID]
	if !ok {
		tr = newProbeTracker(sess.peerID, p.cfg.ProbeWindow, p.cfg.MissLimit)
		p.trackers[sess.peerID] = tr
		p.fastTrackers[sess.peerID].Store(tr)
	}
	sess.tracker = tr

	if oldPrev := p.prevByPeer[sess.peerID]; oldPrev != nil {
		oldPrev.closed.Store(true)
		delete(p.sessionsByRX, oldPrev.rxSID)
	}
	if cur := p.sessionsByPeer[sess.peerID]; cur != nil {
		cur.demotedAt.Store(time.Now().UnixNano())
		p.prevByPeer[sess.peerID] = cur
	}
	p.sessionsByPeer[sess.peerID] = sess
	p.sessionsByRX[sess.rxSID] = sess
	p.publishRXMapLocked()
	p.fastPeers[sess.peerID].Store(sess)
	p.mu.Unlock()

	flipped := tr.setConnected(true)
	p.logger.Info("peer session established", "peer", sess.peerID, "dir", "outbound", "remote", remoteAddr.String(), "rx_sid", sess.rxSID)
	if flipped && p.cfg.OnLinkChange != nil {
		p.cfg.OnLinkChange(sess.peerID, true)
	}
}

func (p *PeerPool) dialLoop(ctx context.Context, peer control.PeerInfo) {
	backoff := 250 * time.Millisecond
	const maxBackoff = 10 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}
		sess := p.fastPeers[peer.NodeID].Load()
		tr := p.fastTrackers[peer.NodeID].Load()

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

		udpAddr, err := net.ResolveUDPAddr("udp", peer.Endpoint)
		if err != nil {
			p.logger.Warn("resolve peer endpoint failed", "peer", peer.NodeID, "endpoint", peer.Endpoint, "err", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		remoteAP := normalizeAddrPort(udpAddr.AddrPort())

		newSess, err := p.performHandshake(ctx, peer.NodeID, remoteAP)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			p.logger.Debug("handshake peer failed", "peer", peer.NodeID, "endpoint", peer.Endpoint, "err", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}

		backoff = 250 * time.Millisecond
		p.installOutboundSession(newSess, remoteAP)
		// Send an immediate probe so RTT/liveness converges without waiting for the next tick.
		p.sendProbe(newSess, time.Now())
	}
}

func (p *PeerPool) performHandshake(ctx context.Context, peerID uint8, remoteAP netip.AddrPort) (*aeadSession, error) {
	pending, err := buildHandshakeInit(p.cfg.NodeID, peerID, p.leafCert, p.privKey, time.Now())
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
		p.logger.Info("peer probe timed out", "peer", sess.peerID)
		if p.cfg.OnLinkChange != nil {
			p.cfg.OnLinkChange(sess.peerID, false)
		}
	}
	var reqBuf [wire.ProbeFrameSize]byte
	n, err := wire.EncodeProbe(reqBuf[:], wire.FrameProbeReq, seq, now.UnixNano())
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
			list := make([]*aeadSession, 0, len(p.sessionsByPeer))
			for _, sess := range p.sessionsByPeer {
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
			p.replayCache.prune(now)
			p.recentResps.prune(now)

			grace := min(defaultRekeyGrace, max(p.cfg.RekeyInterval, 200*time.Millisecond))
			idleCutoff := now.Add(-p.cfg.IdleTimeout).UnixNano()

			var dropped []uint8
			rxDirty := false
			p.mu.Lock()
			for id, pend := range p.pendingInByPeer {
				if now.Sub(pend.createdAt) >= pendingInTTL {
					pend.closed.Store(true)
					delete(p.sessionsByRX, pend.rxSID)
					delete(p.pendingInByPeer, id)
					rxDirty = true
				}
			}
			for id, prev := range p.prevByPeer {
				if p.sessionsByPeer[id] == nil || now.UnixNano()-prev.demotedAt.Load() >= int64(grace) {
					prev.closed.Store(true)
					delete(p.sessionsByRX, prev.rxSID)
					delete(p.prevByPeer, id)
					rxDirty = true
				}
			}
			for id, cur := range p.sessionsByPeer {
				if cur.lastRxNS.Load() < idleCutoff {
					pi := p.desired[id]
					if !pi.Dial {
						cur.closed.Store(true)
						delete(p.sessionsByRX, cur.rxSID)
						delete(p.sessionsByPeer, id)
						p.fastPeers[id].Store(nil)
						rxDirty = true
						if prev := p.prevByPeer[id]; prev != nil {
							prev.closed.Store(true)
							delete(p.sessionsByRX, prev.rxSID)
							delete(p.prevByPeer, id)
						}
						if tr := p.trackers[id]; tr != nil && tr.setConnected(false) {
							dropped = append(dropped, id)
						}
					}
				}
			}
			if rxDirty {
				p.publishRXMapLocked()
			}
			p.mu.Unlock()

			for _, id := range dropped {
				p.logger.Info("peer session expired (idle)", "peer", id)
				if p.cfg.OnLinkChange != nil {
					p.cfg.OnLinkChange(id, false)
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
