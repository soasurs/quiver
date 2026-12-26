// Package transport manages Quiver's post-quantum AEAD-over-UDP peer pool and liveness probing.
package transport

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"sync"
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
	OnLinkChange  func(peerID uint8, up bool)
}

// PeerPool multiplexes authenticated AES-256-GCM peer sessions over a single UDP socket,
// using ML-DSA-65 + P-384 + ML-KEM-1024 hybrid post-quantum handshakes.
type PeerPool struct {
	cfg      Config
	logger   *slog.Logger
	udpConn  *net.UDPConn
	caPool   *x509.CertPool
	leafCert *x509.Certificate
	privKey  *mldsa.PrivateKey

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	reassembler *hsReassembler
	replayCache *initReplayCache
	hsSem       chan struct{}
	txBufPool   sync.Pool

	mu             sync.RWMutex
	sessionsByPeer map[uint8]*aeadSession
	prevByPeer     map[uint8]*aeadSession
	sessionsByRX   map[uint32]*aeadSession
	trackers       map[uint8]*probeTracker
	desired        map[uint8]control.PeerInfo
	dialers        map[uint8]context.CancelFunc
	pendingOut     map[uint64]*pendingHandshake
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
		cfg.ProbeTimeout = cfg.ProbeInterval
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

	ctx, cancel := context.WithCancel(context.Background())
	p := &PeerPool{
		cfg:            cfg,
		logger:         logger,
		udpConn:        udpConn,
		caPool:         caPool,
		leafCert:       leafCert,
		privKey:        privKey,
		ctx:            ctx,
		cancel:         cancel,
		reassembler:    newHSReassembler(),
		replayCache:    newInitReplayCache(),
		hsSem:          make(chan struct{}, hsConcurrencyLimit),
		sessionsByPeer: make(map[uint8]*aeadSession),
		prevByPeer:     make(map[uint8]*aeadSession),
		sessionsByRX:   make(map[uint32]*aeadSession),
		trackers:       make(map[uint8]*probeTracker),
		desired:        make(map[uint8]control.PeerInfo),
		dialers:        make(map[uint8]context.CancelFunc),
		pendingOut:     make(map[uint64]*pendingHandshake),
	}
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
	clear(p.sessionsByRX)
	clear(p.pendingOut)
	p.mu.Unlock()

	_ = p.udpConn.Close()
	p.wg.Wait()
	return nil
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
			p.trackers[id] = newProbeTracker(id, p.cfg.ProbeWindow, p.cfg.MissLimit)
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
			if prev := p.prevByPeer[id]; prev != nil {
				prev.closed.Store(true)
				delete(p.sessionsByRX, prev.rxSID)
				delete(p.prevByPeer, id)
			}
			if tr := p.trackers[id]; tr != nil {
				tr.setConnected(false)
			}
		}
	}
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
	p.mu.RLock()
	tr := p.trackers[peerID]
	sess := p.sessionsByPeer[peerID]
	p.mu.RUnlock()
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
	p.mu.RLock()
	sess := p.sessionsByPeer[peerID]
	p.mu.RUnlock()
	if sess == nil || sess.closed.Load() {
		return fmt.Errorf("%w: %d", ErrPeerNotConnected, peerID)
	}
	if err := p.sendEncrypted(sess, frame); err != nil {
		return err
	}
	sess.tracker.recordTx(len(frame))
	return nil
}

func (p *PeerPool) sendEncrypted(sess *aeadSession, plaintext []byte) error {
	addr := sess.remoteAddr.Load()
	if addr == nil {
		return fmt.Errorf("%w: %d", ErrPeerNotConnected, sess.peerID)
	}
	bp := p.txBufPool.Get().(*[]byte)
	pkt, err := sess.encrypt((*bp)[:0], plaintext)
	if err == nil {
		_, err = p.udpConn.WriteToUDP(pkt, addr)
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
	pktBuf := make([]byte, udpBufPoolSize)
	plainBuf := make([]byte, udpBufPoolSize)
	var respBuf [wire.ProbeFrameSize]byte

	for {
		n, remoteAddr, err := p.udpConn.ReadFromUDP(pktBuf)
		if err != nil {
			if p.ctx.Err() != nil {
				return
			}
			p.logger.Debug("UDP read error", "err", err)
			continue
		}
		if n < 4 {
			continue
		}
		pkt := pktBuf[:n]
		sid := binary.BigEndian.Uint32(pkt[0:4])
		if sid == 0 {
			p.handleHandshakeChunk(remoteAddr, pkt)
			continue
		}

		p.mu.RLock()
		sess := p.sessionsByRX[sid]
		p.mu.RUnlock()
		if sess == nil {
			continue
		}
		plain, err := sess.decrypt(plainBuf, pkt)
		if err != nil {
			continue
		}
		// Authenticated NAT roaming update.
		curAddr := sess.remoteAddr.Load()
		if curAddr == nil || curAddr.Port != remoteAddr.Port || !curAddr.IP.Equal(remoteAddr.IP) {
			sess.remoteAddr.Store(cloneUDPAddr(remoteAddr))
		}
		sess.tracker.recordRx(len(plain))

		typ, err := wire.FrameType(plain)
		if err != nil {
			continue
		}
		switch typ {
		case wire.FrameData:
			if p.cfg.OnData != nil {
				p.cfg.OnData(sess.peerID, plain)
			}
		case wire.FrameProbeReq:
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
			if flippedUp := sess.tracker.recordReply(seq, time.Now(), rttMs); flippedUp && p.cfg.OnLinkChange != nil {
				p.cfg.OnLinkChange(sess.peerID, true)
			}
		}
	}
}

func (p *PeerPool) handleHandshakeChunk(remoteAddr *net.UDPAddr, pkt []byte) {
	msgType, hsID, full, ok := p.reassembler.add(remoteAddr.String(), pkt, time.Now())
	if !ok {
		return
	}
	addrCopy := cloneUDPAddr(remoteAddr)

	select {
	case p.hsSem <- struct{}{}:
		p.wg.Go(func() {
			defer func() { <-p.hsSem }()
			switch msgType {
			case hsMsgInit:
				p.processInboundInit(addrCopy, hsID, full)
			case hsMsgResp:
				p.processInboundResp(addrCopy, hsID, full)
			}
		})
	default:
		p.logger.Debug("dropping handshake under load", "from", remoteAddr.String())
	}
}

func (p *PeerPool) processInboundInit(remoteAddr *net.UDPAddr, hsID uint64, payload []byte) {
	allowPeer := func(peerID uint8) bool {
		p.mu.RLock()
		defer p.mu.RUnlock()
		if len(p.desired) == 0 {
			return false
		}
		_, ok := p.desired[peerID]
		return ok
	}
	sess, respChunks, err := processHandshakeInit(
		hsID,
		payload,
		p.cfg.NodeID,
		p.caPool,
		p.leafCert,
		p.privKey,
		p.replayCache,
		allowPeer,
		time.Now(),
	)
	if err != nil {
		p.logger.Debug("rejected inbound handshake init", "from", remoteAddr.String(), "err", err)
		return
	}
	sess.remoteAddr.Store(cloneUDPAddr(remoteAddr))
	p.installSession(sess, remoteAddr, "inbound")
	for _, chunk := range respChunks {
		_, _ = p.udpConn.WriteToUDP(chunk, remoteAddr)
	}
}

func (p *PeerPool) processInboundResp(remoteAddr *net.UDPAddr, hsID uint64, payload []byte) {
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
	sess.remoteAddr.Store(cloneUDPAddr(remoteAddr))
	select {
	case pending.done <- sess:
	default:
	}
}

func (p *PeerPool) installSession(sess *aeadSession, remoteAddr *net.UDPAddr, dir string) {
	var flipped bool
	p.mu.Lock()
	tr, ok := p.trackers[sess.peerID]
	if !ok {
		tr = newProbeTracker(sess.peerID, p.cfg.ProbeWindow, p.cfg.MissLimit)
		p.trackers[sess.peerID] = tr
	}
	sess.tracker = tr

	if oldPrev := p.prevByPeer[sess.peerID]; oldPrev != nil {
		oldPrev.closed.Store(true)
		delete(p.sessionsByRX, oldPrev.rxSID)
	}
	if cur := p.sessionsByPeer[sess.peerID]; cur != nil {
		p.prevByPeer[sess.peerID] = cur
	}
	p.sessionsByPeer[sess.peerID] = sess
	p.sessionsByRX[sess.rxSID] = sess
	p.mu.Unlock()

	flipped = tr.setConnected(true)
	p.logger.Info("peer session established", "peer", sess.peerID, "dir", dir, "remote", remoteAddr.String(), "rx_sid", sess.rxSID)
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
		p.mu.RLock()
		sess := p.sessionsByPeer[peer.NodeID]
		tr := p.trackers[peer.NodeID]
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

		udpAddr, err := net.ResolveUDPAddr("udp", peer.Endpoint)
		if err != nil {
			p.logger.Warn("resolve peer endpoint failed", "peer", peer.NodeID, "endpoint", peer.Endpoint, "err", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}

		newSess, err := p.performHandshake(ctx, peer.NodeID, udpAddr)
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
		p.installSession(newSess, udpAddr, "outbound")
		// Send an immediate probe so RTT/liveness converges without waiting for the next tick.
		p.sendProbe(newSess, time.Now())
	}
}

func (p *PeerPool) performHandshake(ctx context.Context, peerID uint8, udpAddr *net.UDPAddr) (*aeadSession, error) {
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
			_, _ = p.udpConn.WriteToUDP(chunk, udpAddr)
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
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			return
		case now := <-ticker.C:
			p.reassembler.prune(now)
			p.replayCache.prune(now)

			grace := min(defaultRekeyGrace, max(p.cfg.RekeyInterval, 200*time.Millisecond))
			idleCutoff := now.Add(-p.cfg.IdleTimeout).UnixNano()

			var dropped []uint8
			p.mu.Lock()
			for id, cur := range p.sessionsByPeer {
				if prev := p.prevByPeer[id]; prev != nil {
					if now.Sub(cur.createdAt) >= grace {
						prev.closed.Store(true)
						delete(p.sessionsByRX, prev.rxSID)
						delete(p.prevByPeer, id)
					}
				}
				if cur.lastRxNS.Load() < idleCutoff {
					pi := p.desired[id]
					if !pi.Dial {
						cur.closed.Store(true)
						delete(p.sessionsByRX, cur.rxSID)
						delete(p.sessionsByPeer, id)
						if tr := p.trackers[id]; tr != nil && tr.setConnected(false) {
							dropped = append(dropped, id)
						}
					}
				}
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
