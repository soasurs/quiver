package transport

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultRelayIdleTimeout   = 60 * time.Second
	relayBufSize              = 2048
	relayUpBatchSize          = 16
	relayControlUpstreamBuf   = 256 * 1024
	relayDataUpstreamBuf      = 512 * 1024
	defaultControlMaxSessions = 128
	defaultDataMaxSessions    = 512
)

// UDPRelayConfig configures a transparent UDP relay used to forward encrypted QUIC control traffic.
type UDPRelayConfig struct {
	ListenAddr  string
	TargetAddr  string
	FWMark      int
	ControlQoS  bool
	IdleTimeout time.Duration
	MaxSessions int
	Logger      *slog.Logger
}

type relaySession struct {
	clientAddr netip.AddrPort
	upstream   *net.UDPConn
	batchConn  *udpBatchConn
	txState    txBatchState // owned exclusively by UDPRelay.readLoop
	lastActive atomic.Int64
	closed     atomic.Bool
	cancel     context.CancelFunc
}

// UDPRelay forwards UDP datagrams between downstream clients and an upstream controller target.
// Because traffic stays encrypted end-to-end with QUIC mTLS, the relay never terminates TLS.
type UDPRelay struct {
	cfg         UDPRelayConfig
	logger      *slog.Logger
	listenConn  *net.UDPConn
	listenBatch *udpBatchConn
	targetAddr  netip.AddrPort

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	snap     atomic.Pointer[map[netip.AddrPort]*relaySession]
	mu       sync.Mutex
	sessions map[netip.AddrPort]*relaySession
}

// NewUDPRelay binds the relay listening UDP socket and resolves TargetAddr.
func NewUDPRelay(cfg UDPRelayConfig) (*UDPRelay, error) {
	if cfg.ListenAddr == "" || cfg.TargetAddr == "" {
		return nil, fmt.Errorf("udprelay: listen_addr and target_addr are required")
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultRelayIdleTimeout
	}
	if cfg.MaxSessions <= 0 {
		if cfg.ControlQoS {
			cfg.MaxSessions = defaultControlMaxSessions
		} else {
			cfg.MaxSessions = defaultDataMaxSessions
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	targetAddr, err := net.ResolveUDPAddr("udp", cfg.TargetAddr)
	if err != nil {
		return nil, fmt.Errorf("udprelay: resolve target %q: %w", cfg.TargetAddr, err)
	}
	listenConn, err := ListenUDP(cfg.ListenAddr, cfg.FWMark)
	if err != nil {
		return nil, fmt.Errorf("udprelay: listen %q: %w", cfg.ListenAddr, err)
	}
	if cfg.ControlQoS {
		SetControlQoS(listenConn)
	}
	listenBatch, err := newUDPBatchConn(listenConn, false, false)
	if err != nil {
		_ = listenConn.Close()
		return nil, fmt.Errorf("udprelay: init batch conn: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &UDPRelay{
		cfg:         cfg,
		logger:      logger,
		listenConn:  listenConn,
		listenBatch: listenBatch,
		targetAddr:  normalizeAddrPort(targetAddr.AddrPort()),
		ctx:         ctx,
		cancel:      cancel,
		sessions:    make(map[netip.AddrPort]*relaySession),
	}
	empty := make(map[netip.AddrPort]*relaySession)
	r.snap.Store(&empty)
	return r, nil
}

func (r *UDPRelay) publishSnapLocked() {
	cp := maps.Clone(r.sessions)
	r.snap.Store(&cp)
}

// LocalAddr returns the bound listening UDP address.
func (r *UDPRelay) LocalAddr() net.Addr {
	return r.listenConn.LocalAddr()
}

// Start begins forwarding datagrams and reaping idle sessions.
func (r *UDPRelay) Start() {
	r.wg.Go(r.readLoop)
	r.wg.Go(r.reapLoop)
}

// Close shuts down the listener and all active upstream sockets.
func (r *UDPRelay) Close() error {
	r.cancel()
	_ = r.listenConn.Close()

	r.mu.Lock()
	for k, sess := range r.sessions {
		sess.closed.Store(true)
		sess.cancel()
		_ = sess.upstream.Close()
		delete(r.sessions, k)
	}
	r.publishSnapLocked()
	r.mu.Unlock()

	r.wg.Wait()
	return nil
}

func (r *UDPRelay) readLoop() {
	var rxBufs [MaxBatchSize][]byte
	for i := range rxBufs {
		rxBufs[i] = make([]byte, relayBufSize)
	}
	var rxSizes [MaxBatchSize]int
	var rxAddrs [MaxBatchSize]netip.AddrPort
	var rxState rxBatchState
	var outPkts [MaxBatchSize][]byte
	var outAddrs [MaxBatchSize]netip.AddrPort
	for i := range outAddrs {
		outAddrs[i] = r.targetAddr
	}

	var lastClient netip.AddrPort
	var lastSess *relaySession

	for {
		n, err := r.listenBatch.ReadBatch(&rxState, rxBufs[:], rxSizes[:], rxAddrs[:])
		if err != nil {
			if r.ctx.Err() != nil {
				return
			}
			r.logger.Debug("udprelay read error", "err", err)
			continue
		}

		nowNS := time.Now().UnixNano()
		sessMap := *r.snap.Load()
		var grpSess *relaySession
		grpLen := 0

		for i := range n {
			clientAddr := normalizeAddrPort(rxAddrs[i])
			var sess *relaySession
			if clientAddr == lastClient && lastSess != nil && !lastSess.closed.Load() {
				sess = lastSess
			} else {
				sess = sessMap[clientAddr]
				if sess == nil || sess.closed.Load() {
					var gErr error
					sess, gErr = r.getOrCreateSession(clientAddr)
					if gErr != nil {
						r.logger.Warn("udprelay upstream open failed", "client", clientAddr.String(), "err", gErr)
						continue
					}
					sessMap = *r.snap.Load()
				}
				lastClient = clientAddr
				lastSess = sess
			}

			if grpSess != nil && sess != grpSess {
				grpSess.lastActive.Store(nowNS)
				_ = grpSess.batchConn.WriteBatch(&grpSess.txState, outPkts[:grpLen], outAddrs[:grpLen])
				grpLen = 0
			}
			grpSess = sess
			outPkts[grpLen] = rxBufs[i][:rxSizes[i]]
			grpLen++
		}
		if grpSess != nil && grpLen > 0 {
			grpSess.lastActive.Store(nowNS)
			_ = grpSess.batchConn.WriteBatch(&grpSess.txState, outPkts[:grpLen], outAddrs[:grpLen])
		}
	}
}

func (r *UDPRelay) getOrCreateSession(clientAddr netip.AddrPort) (*relaySession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sess, ok := r.sessions[clientAddr]; ok && !sess.closed.Load() {
		return sess, nil
	}
	if r.cfg.MaxSessions > 0 && len(r.sessions) >= r.cfg.MaxSessions {
		var oldestKey netip.AddrPort
		var oldest *relaySession
		for k, s := range r.sessions {
			if oldest == nil || s.lastActive.Load() < oldest.lastActive.Load() {
				oldestKey = k
				oldest = s
			}
		}
		if oldest != nil {
			oldest.closed.Store(true)
			oldest.cancel()
			_ = oldest.upstream.Close()
			delete(r.sessions, oldestKey)
		}
	}
	bindAddr := "0.0.0.0:0"
	if r.targetAddr.Addr().Is6() {
		bindAddr = "[::]:0"
	}
	upstreamBuf := relayDataUpstreamBuf
	if r.cfg.ControlQoS {
		upstreamBuf = relayControlUpstreamBuf
	}
	upstream, err := ListenUDPWithBuf(bindAddr, r.cfg.FWMark, upstreamBuf)
	if err != nil {
		return nil, err
	}
	if r.cfg.ControlQoS {
		SetControlQoS(upstream)
	}
	upBatch, err := newUDPBatchConn(upstream, false, false)
	if err != nil {
		_ = upstream.Close()
		return nil, err
	}
	sCtx, sCancel := context.WithCancel(r.ctx)
	sess := &relaySession{
		clientAddr: clientAddr,
		upstream:   upstream,
		batchConn:  upBatch,
		cancel:     sCancel,
	}
	sess.lastActive.Store(time.Now().UnixNano())
	r.sessions[clientAddr] = sess
	r.publishSnapLocked()

	r.wg.Go(func() {
		defer func() {
			sess.closed.Store(true)
			r.mu.Lock()
			if cur := r.sessions[clientAddr]; cur == sess {
				delete(r.sessions, clientAddr)
				r.publishSnapLocked()
			}
			r.mu.Unlock()
			_ = upstream.Close()
		}()
		var rxBufs [relayUpBatchSize][]byte
		for i := range rxBufs {
			rxBufs[i] = make([]byte, relayBufSize)
		}
		var rxSizes [relayUpBatchSize]int
		var rxAddrs [relayUpBatchSize]netip.AddrPort
		var rxState rxBatchState
		var txState txBatchState
		var outPkts [relayUpBatchSize][]byte
		var outAddrs [relayUpBatchSize]netip.AddrPort
		for i := range outAddrs {
			outAddrs[i] = sess.clientAddr
		}
		for {
			n, err := sess.batchConn.ReadBatch(&rxState, rxBufs[:], rxSizes[:], rxAddrs[:])
			if err != nil {
				if sCtx.Err() != nil || r.ctx.Err() != nil {
					return
				}
				return
			}
			sess.lastActive.Store(time.Now().UnixNano())
			for i := range n {
				outPkts[i] = rxBufs[i][:rxSizes[i]]
			}
			_ = r.listenBatch.WriteBatch(&txState, outPkts[:n], outAddrs[:n])
		}
	})
	return sess, nil
}

func (r *UDPRelay) reapLoop() {
	interval := min(max(r.cfg.IdleTimeout/3, 50*time.Millisecond), 15*time.Second)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-r.ctx.Done():
			return
		case now := <-ticker.C:
			cutoff := now.Add(-r.cfg.IdleTimeout).UnixNano()
			dirty := false
			r.mu.Lock()
			for k, sess := range r.sessions {
				if sess.lastActive.Load() < cutoff {
					sess.closed.Store(true)
					sess.cancel()
					_ = sess.upstream.Close()
					delete(r.sessions, k)
					dirty = true
				}
			}
			if dirty {
				r.publishSnapLocked()
			}
			r.mu.Unlock()
		}
	}
}
