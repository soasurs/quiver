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
	targetAddr netip.AddrPort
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
	cfg           UDPRelayConfig
	logger        *slog.Logger
	listenConn    *net.UDPConn
	listenBatch   *udpBatchConn
	targetAddr    atomic.Pointer[netip.AddrPort]
	idleTimeoutNS atomic.Int64
	maxSessions   atomic.Int32
	reapResetCh   chan struct{}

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
		reapResetCh: make(chan struct{}, 1),
		ctx:         ctx,
		cancel:      cancel,
		sessions:    make(map[netip.AddrPort]*relaySession),
	}
	normTarget := normalizeAddrPort(targetAddr.AddrPort())
	r.targetAddr.Store(&normTarget)
	r.idleTimeoutNS.Store(int64(cfg.IdleTimeout))
	r.maxSessions.Store(int32(cfg.MaxSessions))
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

// UpdateConfig validates and applies a new target address, idle timeout, and session cap
// without closing the listening UDP socket. If the target address changes, active upstream
// sessions are closed so subsequent packets establish fresh upstream sockets to the new target.
func (r *UDPRelay) UpdateConfig(targetAddr string, idleTimeout time.Duration, maxSessions int) error {
	if targetAddr == "" {
		return fmt.Errorf("udprelay: target_addr is required")
	}
	resolved, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return fmt.Errorf("udprelay: resolve target %q: %w", targetAddr, err)
	}
	r.UpdateResolvedConfig(resolved.AddrPort(), idleTimeout, maxSessions)
	return nil
}

// UpdateResolvedConfig atomically applies a pre-resolved target address, idle timeout,
// and session cap without performing DNS resolution or closing the listening UDP socket.
func (r *UDPRelay) UpdateResolvedConfig(target netip.AddrPort, idleTimeout time.Duration, maxSessions int) {
	if idleTimeout <= 0 {
		idleTimeout = defaultRelayIdleTimeout
	}
	if maxSessions <= 0 {
		if r.cfg.ControlQoS {
			maxSessions = defaultControlMaxSessions
		} else {
			maxSessions = defaultDataMaxSessions
		}
	}

	newTarget := normalizeAddrPort(target)

	r.mu.Lock()
	oldTarget := *r.targetAddr.Load()
	oldIdle := time.Duration(r.idleTimeoutNS.Load())

	r.targetAddr.Store(&newTarget)
	r.idleTimeoutNS.Store(int64(idleTimeout))
	r.maxSessions.Store(int32(maxSessions))

	dirty := false
	if newTarget != oldTarget {
		for k, sess := range r.sessions {
			sess.closed.Store(true)
			sess.cancel()
			_ = sess.upstream.Close()
			delete(r.sessions, k)
			dirty = true
		}
	} else if maxSessions > 0 && len(r.sessions) > maxSessions {
		for len(r.sessions) > maxSessions {
			var oldestKey netip.AddrPort
			var oldest *relaySession
			for k, s := range r.sessions {
				if oldest == nil || s.lastActive.Load() < oldest.lastActive.Load() {
					oldestKey = k
					oldest = s
				}
			}
			if oldest == nil {
				break
			}
			oldest.closed.Store(true)
			oldest.cancel()
			_ = oldest.upstream.Close()
			delete(r.sessions, oldestKey)
			dirty = true
		}
	}
	if dirty {
		r.publishSnapLocked()
	}
	r.mu.Unlock()

	if idleTimeout != oldIdle {
		select {
		case r.reapResetCh <- struct{}{}:
		default:
		}
	}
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
	var cachedTarget netip.AddrPort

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
		flushGroup := func(sess *relaySession, count int) {
			if sess.targetAddr != cachedTarget {
				for j := range outAddrs {
					outAddrs[j] = sess.targetAddr
				}
				cachedTarget = sess.targetAddr
			}
			sess.lastActive.Store(nowNS)
			_ = sess.batchConn.WriteBatch(&sess.txState, outPkts[:count], outAddrs[:count])
		}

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
				flushGroup(grpSess, grpLen)
				grpLen = 0
			}
			grpSess = sess
			outPkts[grpLen] = rxBufs[i][:rxSizes[i]]
			grpLen++
		}
		if grpSess != nil && grpLen > 0 {
			flushGroup(grpSess, grpLen)
		}
	}
}

func (r *UDPRelay) getOrCreateSession(clientAddr netip.AddrPort) (*relaySession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sess, ok := r.sessions[clientAddr]; ok && !sess.closed.Load() {
		return sess, nil
	}
	if maxSess := int(r.maxSessions.Load()); maxSess > 0 && len(r.sessions) >= maxSess {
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
	target := *r.targetAddr.Load()
	bindAddr := "0.0.0.0:0"
	if target.Addr().Is6() {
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
		targetAddr: target,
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
	reapInterval := func(idle time.Duration) time.Duration {
		return min(max(idle/3, 50*time.Millisecond), 15*time.Second)
	}
	idle := time.Duration(r.idleTimeoutNS.Load())
	ticker := time.NewTicker(reapInterval(idle))
	defer ticker.Stop()

	for {
		select {
		case <-r.ctx.Done():
			return
		case <-r.reapResetCh:
			idle = time.Duration(r.idleTimeoutNS.Load())
			ticker.Reset(reapInterval(idle))
		case now := <-ticker.C:
			idle = time.Duration(r.idleTimeoutNS.Load())
			cutoff := now.Add(-idle).UnixNano()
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
