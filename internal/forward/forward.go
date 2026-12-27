// Package forward implements built-in TCP and UDP port forwarding for quiverd.
package forward

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/soasurs/quiver/internal/transport"
)

const (
	defaultUDPIdleTimeout = 300 * time.Second
	defaultMaxTCPConns    = 2048
	defaultMaxUDPSessions = 512
	tcpDialTimeout        = 5 * time.Second
	tcpKeepAlive          = 30 * time.Second
)

// Rule configures one TCP and/or UDP port-forwarding listener.
type Rule struct {
	Name           string `json:"name,omitempty"`
	Listen         string `json:"listen"`
	Target         string `json:"target"`
	Proto          string `json:"proto,omitempty"`            // "tcp", "udp", or "tcp+udp" (default)
	IdleTimeoutSec int    `json:"idle_timeout_sec,omitzero"`  // UDP idle timeout (default 300s)
	MaxTCPConns    int    `json:"max_tcp_conns,omitzero"`     // Concurrent TCP limit (default 2048)
	MaxUDPSessions int    `json:"max_udp_sessions,omitzero"`  // Active UDP session limit (default 512)
}

type tcpForwarder struct {
	rule Rule
	ln   net.Listener
	sem  chan struct{}
}

// Manager owns all configured TCP listeners and UDP relays.
type Manager struct {
	logger    *slog.Logger
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	dialer    net.Dialer
	tcpFwds   []*tcpForwarder
	udpRelays []*transport.UDPRelay
}

// NewManager validates rules and binds all requested TCP and UDP listeners.
func NewManager(rules []Rule, fwmark int, logger *slog.Logger) (*Manager, error) {
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		logger: logger,
		ctx:    ctx,
		cancel: cancel,
		dialer: net.Dialer{Timeout: tcpDialTimeout, KeepAlive: tcpKeepAlive},
	}

	cleanup := func() {
		for _, tf := range m.tcpFwds {
			_ = tf.ln.Close()
		}
		for _, ur := range m.udpRelays {
			_ = ur.Close()
		}
		cancel()
	}

	for i, r := range rules {
		if r.Listen == "" || r.Target == "" {
			cleanup()
			return nil, fmt.Errorf("forward: rule[%d] requires listen and target", i)
		}
		proto := strings.ToLower(strings.TrimSpace(r.Proto))
		if proto == "" {
			proto = "tcp+udp"
		}
		if proto != "tcp" && proto != "udp" && proto != "tcp+udp" {
			cleanup()
			return nil, fmt.Errorf("forward: rule[%d] invalid proto %q (expected tcp, udp, or tcp+udp)", i, r.Proto)
		}
		r.Proto = proto

		if proto == "tcp" || proto == "tcp+udp" {
			ln, err := net.Listen("tcp", r.Listen)
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("forward: rule[%d] TCP listen %q: %w", i, r.Listen, err)
			}
			maxConns := r.MaxTCPConns
			if maxConns <= 0 {
				maxConns = defaultMaxTCPConns
			}
			m.tcpFwds = append(m.tcpFwds, &tcpForwarder{
				rule: r,
				ln:   ln,
				sem:  make(chan struct{}, maxConns),
			})
		}

		if proto == "udp" || proto == "tcp+udp" {
			idle := defaultUDPIdleTimeout
			if r.IdleTimeoutSec > 0 {
				idle = time.Duration(r.IdleTimeoutSec) * time.Second
			}
			maxSess := r.MaxUDPSessions
			if maxSess <= 0 {
				maxSess = defaultMaxUDPSessions
			}
			ur, err := transport.NewUDPRelay(transport.UDPRelayConfig{
				ListenAddr:  r.Listen,
				TargetAddr:  r.Target,
				FWMark:      fwmark,
				IdleTimeout: idle,
				MaxSessions: maxSess,
				Logger:      logger.With("rule", r.Name, "proto", "udp"),
			})
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("forward: rule[%d] UDP listen %q: %w", i, r.Listen, err)
			}
			m.udpRelays = append(m.udpRelays, ur)
		}
	}
	return m, nil
}

// TCPAddrs returns bound TCP listener addresses.
func (m *Manager) TCPAddrs() []net.Addr {
	addrs := make([]net.Addr, 0, len(m.tcpFwds))
	for _, tf := range m.tcpFwds {
		addrs = append(addrs, tf.ln.Addr())
	}
	return addrs
}

// UDPAddrs returns bound UDP relay listener addresses.
func (m *Manager) UDPAddrs() []net.Addr {
	addrs := make([]net.Addr, 0, len(m.udpRelays))
	for _, ur := range m.udpRelays {
		addrs = append(addrs, ur.LocalAddr())
	}
	return addrs
}

// Start launches all TCP accept loops and UDP relays.
func (m *Manager) Start() {
	for _, tf := range m.tcpFwds {
		m.logger.Info("TCP forwarder started", "name", tf.rule.Name, "listen", tf.ln.Addr().String(), "target", tf.rule.Target)
		m.wg.Go(func() {
			m.acceptTCP(tf)
		})
	}
	for _, ur := range m.udpRelays {
		m.logger.Info("UDP forwarder started", "listen", ur.LocalAddr().String())
		ur.Start()
	}
}

// Close stops all listeners, active TCP relays, and UDP relays.
func (m *Manager) Close() error {
	m.cancel()
	for _, tf := range m.tcpFwds {
		_ = tf.ln.Close()
	}
	for _, ur := range m.udpRelays {
		_ = ur.Close()
	}
	m.wg.Wait()
	return nil
}

func (m *Manager) acceptTCP(tf *tcpForwarder) {
	for {
		client, err := tf.ln.Accept()
		if err != nil {
			if m.ctx.Err() != nil {
				return
			}
			m.logger.Warn("TCP accept error", "name", tf.rule.Name, "err", err)
			continue
		}
		select {
		case tf.sem <- struct{}{}:
			m.wg.Go(func() {
				defer func() { <-tf.sem }()
				m.pipeTCP(client, tf.rule)
			})
		default:
			_ = client.Close()
			m.logger.Warn("TCP forward connection limit reached", "name", tf.rule.Name, "limit", cap(tf.sem))
		}
	}
}

func tuneTCP(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(tcpKeepAlive)
	}
}

func closeWrite(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

func (m *Manager) pipeTCP(client net.Conn, rule Rule) {
	defer client.Close()
	tuneTCP(client)

	upstream, err := m.dialer.DialContext(m.ctx, "tcp", rule.Target)
	if err != nil {
		if m.ctx.Err() == nil {
			m.logger.Debug("TCP dial target failed", "name", rule.Name, "target", rule.Target, "err", err)
		}
		return
	}
	defer upstream.Close()
	tuneTCP(upstream)

	stopClose := context.AfterFunc(m.ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopClose()

	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = io.Copy(upstream, client)
		closeWrite(upstream)
	})
	wg.Go(func() {
		_, _ = io.Copy(client, upstream)
		closeWrite(client)
	})
	wg.Wait()
}
