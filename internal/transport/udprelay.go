package transport

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultRelayIdleTimeout = 60 * time.Second
	relayBufSize            = 4096
)

// UDPRelayConfig configures a transparent UDP relay used to forward encrypted QUIC control traffic.
type UDPRelayConfig struct {
	ListenAddr  string
	TargetAddr  string
	FWMark      int
	ControlQoS  bool
	IdleTimeout time.Duration
	Logger      *slog.Logger
}

type relaySession struct {
	clientAddr netip.AddrPort
	upstream   *net.UDPConn
	lastActive atomic.Int64
	cancel     context.CancelFunc
}

// UDPRelay forwards UDP datagrams between downstream clients and an upstream controller target.
// Because traffic stays encrypted end-to-end with QUIC mTLS, the relay never terminates TLS.
type UDPRelay struct {
	cfg        UDPRelayConfig
	logger     *slog.Logger
	listenConn *net.UDPConn
	targetAddr netip.AddrPort

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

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
	ctx, cancel := context.WithCancel(context.Background())
	return &UDPRelay{
		cfg:        cfg,
		logger:     logger,
		listenConn: listenConn,
		targetAddr: normalizeAddrPort(targetAddr.AddrPort()),
		ctx:        ctx,
		cancel:     cancel,
		sessions:   make(map[netip.AddrPort]*relaySession),
	}, nil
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
		sess.cancel()
		_ = sess.upstream.Close()
		delete(r.sessions, k)
	}
	r.mu.Unlock()

	r.wg.Wait()
	return nil
}

func (r *UDPRelay) readLoop() {
	buf := make([]byte, relayBufSize)
	for {
		n, clientAddr, err := r.listenConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if r.ctx.Err() != nil {
				return
			}
			r.logger.Debug("udprelay read error", "err", err)
			continue
		}
		clientAddr = normalizeAddrPort(clientAddr)
		sess, err := r.getOrCreateSession(clientAddr)
		if err != nil {
			r.logger.Warn("udprelay upstream open failed", "client", clientAddr.String(), "err", err)
			continue
		}
		sess.lastActive.Store(time.Now().UnixNano())
		_, _ = sess.upstream.WriteToUDPAddrPort(buf[:n], r.targetAddr)
	}
}

func (r *UDPRelay) getOrCreateSession(clientAddr netip.AddrPort) (*relaySession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sess, ok := r.sessions[clientAddr]; ok {
		return sess, nil
	}
	bindAddr := "0.0.0.0:0"
	if r.targetAddr.Addr().Is6() {
		bindAddr = "[::]:0"
	}
	upstream, err := ListenUDP(bindAddr, r.cfg.FWMark)
	if err != nil {
		return nil, err
	}
	if r.cfg.ControlQoS {
		SetControlQoS(upstream)
	}
	sCtx, sCancel := context.WithCancel(r.ctx)
	sess := &relaySession{
		clientAddr: clientAddr,
		upstream:   upstream,
		cancel:     sCancel,
	}
	sess.lastActive.Store(time.Now().UnixNano())
	r.sessions[clientAddr] = sess

	r.wg.Go(func() {
		defer func() {
			r.mu.Lock()
			if cur := r.sessions[clientAddr]; cur == sess {
				delete(r.sessions, clientAddr)
			}
			r.mu.Unlock()
			_ = upstream.Close()
		}()
		buf := make([]byte, relayBufSize)
		for {
			n, _, err := upstream.ReadFromUDPAddrPort(buf)
			if err != nil {
				if sCtx.Err() != nil || r.ctx.Err() != nil {
					return
				}
				return
			}
			sess.lastActive.Store(time.Now().UnixNano())
			_, _ = r.listenConn.WriteToUDPAddrPort(buf[:n], sess.clientAddr)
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
			r.mu.Lock()
			for k, sess := range r.sessions {
				if sess.lastActive.Load() < cutoff {
					sess.cancel()
					_ = sess.upstream.Close()
					delete(r.sessions, k)
				}
			}
			r.mu.Unlock()
		}
	}
}
