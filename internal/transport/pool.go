// Package transport manages Quiver's mTLS QUIC Datagram peer pool and liveness probing.
package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/pki"
	"github.com/soasurs/quiver/internal/wire"
)

var (
	ErrPeerNotConnected = errors.New("transport: peer not connected")
	ErrPoolClosed       = errors.New("transport: pool closed")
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
	Logger        *slog.Logger
	OnData        func(fromPeer uint8, frame []byte)
	OnLinkChange  func(peerID uint8, up bool)
}

type peerSession struct {
	peerID  uint8
	conn    *quic.Conn
	tracker *probeTracker
	cancel  context.CancelFunc
	closed  atomic.Bool
}

// PeerPool multiplexes inbound and outbound mTLS QUIC Datagram connections over one UDP socket.
type PeerPool struct {
	cfg       Config
	logger    *slog.Logger
	udpConn   *net.UDPConn
	transport *quic.Transport
	listener  *quic.Listener
	quicCfg   *quic.Config
	serverTLS *tls.Config

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu       sync.RWMutex
	sessions map[uint8]*peerSession
	trackers map[uint8]*probeTracker
	desired  map[uint8]control.PeerInfo
	dialers  map[uint8]context.CancelFunc
}

// NewPeerPool binds the UDP socket and prepares the QUIC transport listener.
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
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	serverTLS, err := pki.LoadServerTLSConfig(cfg.CAPEM, cfg.CertPEM, cfg.KeyPEM, pki.DataALPN)
	if err != nil {
		return nil, fmt.Errorf("transport: server TLS: %w", err)
	}
	udpConn, err := ListenUDP(cfg.ListenAddr, cfg.FWMark)
	if err != nil {
		return nil, fmt.Errorf("transport: listen UDP %s: %w", cfg.ListenAddr, err)
	}
	tr := &quic.Transport{Conn: udpConn}
	quicCfg := &quic.Config{
		EnableDatagrams:   true,
		CongestionControl: quic.CongestionControlNone,
		KeepAlivePeriod:   15 * time.Second,
		MaxIdleTimeout:    45 * time.Second,
	}
	ln, err := tr.Listen(serverTLS, quicCfg)
	if err != nil {
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("transport: QUIC listen: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &PeerPool{
		cfg:       cfg,
		logger:    logger,
		udpConn:   udpConn,
		transport: tr,
		listener:  ln,
		quicCfg:   quicCfg,
		serverTLS: serverTLS,
		ctx:       ctx,
		cancel:    cancel,
		sessions:  make(map[uint8]*peerSession),
		trackers:  make(map[uint8]*probeTracker),
		desired:   make(map[uint8]control.PeerInfo),
		dialers:   make(map[uint8]context.CancelFunc),
	}, nil
}

// LocalAddr returns the bound UDP address.
func (p *PeerPool) LocalAddr() net.Addr {
	return p.udpConn.LocalAddr()
}

// Start launches the inbound QUIC accept loop.
func (p *PeerPool) Start() {
	p.wg.Go(p.acceptLoop)
}

// Close shuts down all peer sessions, dialers, listener, and the underlying UDP socket.
func (p *PeerPool) Close() error {
	p.cancel()
	_ = p.listener.Close()

	p.mu.Lock()
	for id, stop := range p.dialers {
		stop()
		delete(p.dialers, id)
	}
	for id, sess := range p.sessions {
		sess.cancel()
		_ = sess.conn.CloseWithError(0, "shutdown")
		delete(p.sessions, id)
	}
	p.mu.Unlock()

	_ = p.transport.Close()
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
	// Stop dialers no longer desired or switched to passive.
	for id, stop := range p.dialers {
		pi, ok := nextDesired[id]
		if !ok || !pi.Dial || pi.Endpoint == "" {
			stop()
			delete(p.dialers, id)
		}
	}
	// Close active sessions no longer in desired set.
	for id, sess := range p.sessions {
		if _, ok := nextDesired[id]; !ok {
			sess.cancel()
			_ = sess.conn.CloseWithError(0, "peer removed")
			delete(p.sessions, id)
			if tr := p.trackers[id]; tr != nil {
				tr.setConnected(false)
			}
		}
	}
	// Start dialers for desired outbound peers.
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
	sess := p.sessions[peerID]
	p.mu.RUnlock()
	if sess == nil || tr == nil {
		return false
	}
	return tr.isUp()
}

// SendData transmits a pre-encoded Quiver DATA frame over peerID's QUIC Datagram channel.
func (p *PeerPool) SendData(peerID uint8, frame []byte) error {
	p.mu.RLock()
	sess := p.sessions[peerID]
	p.mu.RUnlock()
	if sess == nil || sess.closed.Load() {
		return fmt.Errorf("%w: %d", ErrPeerNotConnected, peerID)
	}
	if err := sess.conn.SendDatagram(frame); err != nil {
		return err
	}
	sess.tracker.recordTx(len(frame))
	return nil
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

func (p *PeerPool) acceptLoop() {
	for {
		conn, err := p.listener.Accept(p.ctx)
		if err != nil {
			if p.ctx.Err() != nil {
				return
			}
			p.logger.Warn("peer accept error", "err", err)
			continue
		}
		state := conn.ConnectionState()
		if len(state.TLS.PeerCertificates) == 0 {
			_ = conn.CloseWithError(1, "missing peer certificate")
			continue
		}
		peerID, err := pki.ExtractNodeID(state.TLS.PeerCertificates[0])
		if err != nil || peerID == p.cfg.NodeID {
			_ = conn.CloseWithError(1, "invalid peer node ID")
			continue
		}
		p.registerSession(peerID, conn, "inbound")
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
		_, active := p.sessions[peer.NodeID]
		p.mu.RUnlock()
		if active {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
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
		clientTLS, err := pki.LoadClientTLSConfig(
			p.cfg.CAPEM,
			p.cfg.CertPEM,
			p.cfg.KeyPEM,
			pki.NodeDNSName(peer.NodeID),
			pki.DataALPN,
		)
		if err != nil {
			p.logger.Error("client TLS config failed", "peer", peer.NodeID, "err", err)
			return
		}
		dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := p.transport.Dial(dialCtx, udpAddr, clientTLS, p.quicCfg)
		dialCancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			p.logger.Debug("dial peer failed", "peer", peer.NodeID, "endpoint", peer.Endpoint, "err", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		backoff = 250 * time.Millisecond
		p.registerSession(peer.NodeID, conn, "outbound")
	}
}

func (p *PeerPool) registerSession(peerID uint8, conn *quic.Conn, dir string) {
	sCtx, sCancel := context.WithCancel(p.ctx)

	p.mu.Lock()
	tr, ok := p.trackers[peerID]
	if !ok {
		tr = newProbeTracker(peerID, p.cfg.ProbeWindow, p.cfg.MissLimit)
		p.trackers[peerID] = tr
	}
	if prev := p.sessions[peerID]; prev != nil {
		prev.closed.Store(true)
		prev.cancel()
		_ = prev.conn.CloseWithError(0, "superseded")
	}
	sess := &peerSession{
		peerID:  peerID,
		conn:    conn,
		tracker: tr,
		cancel:  sCancel,
	}
	p.sessions[peerID] = sess
	p.mu.Unlock()

	flipped := tr.setConnected(true)
	p.logger.Info("peer connected", "peer", peerID, "dir", dir, "remote", conn.RemoteAddr().String())
	if flipped && p.cfg.OnLinkChange != nil {
		p.cfg.OnLinkChange(peerID, true)
	}

	p.wg.Go(func() { p.recvLoop(sCtx, sess) })
	p.wg.Go(func() { p.probeLoop(sCtx, sess) })
}

func (p *PeerPool) removeSession(sess *peerSession) {
	if !sess.closed.CompareAndSwap(false, true) {
		return
	}
	sess.cancel()
	var notifyDown bool
	p.mu.Lock()
	if cur := p.sessions[sess.peerID]; cur == sess {
		delete(p.sessions, sess.peerID)
		notifyDown = sess.tracker.setConnected(false)
	}
	p.mu.Unlock()
	_ = sess.conn.CloseWithError(0, "closed")
	if notifyDown {
		p.logger.Info("peer disconnected", "peer", sess.peerID)
		if p.cfg.OnLinkChange != nil {
			p.cfg.OnLinkChange(sess.peerID, false)
		}
	}
}

func (p *PeerPool) recvLoop(ctx context.Context, sess *peerSession) {
	defer p.removeSession(sess)
	var respBuf [wire.ProbeFrameSize]byte

	for {
		data, err := sess.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		sess.tracker.recordRx(len(data))
		typ, err := wire.FrameType(data)
		if err != nil {
			continue
		}
		switch typ {
		case wire.FrameData:
			if p.cfg.OnData != nil {
				p.cfg.OnData(sess.peerID, data)
			}
		case wire.FrameProbeReq:
			_, seq, sendNS, err := wire.DecodeProbe(data)
			if err != nil {
				continue
			}
			n, err := wire.EncodeProbe(respBuf[:], wire.FrameProbeResp, seq, sendNS)
			if err == nil {
				_ = sess.conn.SendDatagram(respBuf[:n])
			}
		case wire.FrameProbeResp:
			_, seq, sendNS, err := wire.DecodeProbe(data)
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

func (p *PeerPool) probeLoop(ctx context.Context, sess *peerSession) {
	ticker := time.NewTicker(p.cfg.ProbeInterval)
	defer ticker.Stop()
	var reqBuf [wire.ProbeFrameSize]byte

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			seq, flippedDown := sess.tracker.nextProbe(now, p.cfg.ProbeTimeout)
			if flippedDown && p.cfg.OnLinkChange != nil {
				p.cfg.OnLinkChange(sess.peerID, false)
			}
			n, err := wire.EncodeProbe(reqBuf[:], wire.FrameProbeReq, seq, now.UnixNano())
			if err != nil {
				continue
			}
			if err := sess.conn.SendDatagram(reqBuf[:n]); err != nil {
				if sess.conn.Context().Err() != nil {
					return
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
