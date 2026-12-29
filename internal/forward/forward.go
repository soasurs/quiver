// Package forward implements built-in TCP and UDP port forwarding for quiverd.
package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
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
	Proto          string `json:"proto,omitempty"`           // "tcp", "udp", or "tcp+udp" (default)
	IdleTimeoutSec int    `json:"idle_timeout_sec,omitzero"` // UDP idle timeout (default 300s)
	MaxTCPConns    int    `json:"max_tcp_conns,omitzero"`    // Concurrent TCP limit (default 2048)
	MaxUDPSessions int    `json:"max_udp_sessions,omitzero"` // Active UDP session limit (default 512)
}

type normalizedRule struct {
	rule        Rule
	key         string
	ephemeral   bool
	idle        time.Duration
	resolvedUDP netip.AddrPort
}

type tcpForwarder struct {
	key      string
	boundKey string
	ln       net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	mu     sync.Mutex
	rule   Rule
	active int
	limit  int
}

func (tf *tcpForwarder) snapshotRule() Rule {
	tf.mu.Lock()
	defer tf.mu.Unlock()
	return tf.rule
}

func (tf *tcpForwarder) updateRule(r Rule) bool {
	tf.mu.Lock()
	defer tf.mu.Unlock()
	changed := tf.rule.Name != r.Name || tf.rule.Target != r.Target || tf.rule.MaxTCPConns != r.MaxTCPConns
	tf.rule = r
	tf.limit = r.MaxTCPConns
	return changed
}

func (tf *tcpForwarder) acquire() (Rule, bool) {
	tf.mu.Lock()
	defer tf.mu.Unlock()
	if tf.active >= tf.limit {
		return tf.rule, false
	}
	tf.active++
	return tf.rule, true
}

func (tf *tcpForwarder) release() {
	tf.mu.Lock()
	tf.active--
	tf.mu.Unlock()
}

func (tf *tcpForwarder) close() {
	tf.cancel()
	_ = tf.ln.Close()
	tf.wg.Wait()
}

type udpForwarder struct {
	key      string
	boundKey string
	rule     Rule
	idle     time.Duration
	relay    *transport.UDPRelay
}

// Manager owns all configured TCP listeners and UDP relays.
type Manager struct {
	logger *slog.Logger
	fwmark int
	dialer net.Dialer

	opMu    sync.Mutex // serializes Start, Reload, Close
	mu      sync.RWMutex
	started bool
	closed  bool
	tcpFwds []*tcpForwarder
	udpFwds []*udpForwarder
}

func canonicalListenKey(addr string) (key string, ephemeral bool, err error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", false, err
	}
	if port == "0" {
		return addr, true, nil
	}
	if host != "" {
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			host = ip.Unmap().String()
		}
	}
	return net.JoinHostPort(host, port), false, nil
}

func matchesListenKey(exKey, exBoundKey, wantKey string) bool {
	if exKey == wantKey || exBoundKey == wantKey {
		return true
	}
	if host, port, err := net.SplitHostPort(wantKey); err == nil && host == "" {
		return exBoundKey == net.JoinHostPort("::", port)
	}
	return false
}

func validateAndNormalizeRules(rules []Rule) (tcpRules, udpRules []normalizedRule, err error) {
	seenTCP := make(map[string]bool, len(rules))
	seenUDP := make(map[string]bool, len(rules))

	for i, r := range rules {
		if r.Listen == "" || r.Target == "" {
			return nil, nil, fmt.Errorf("forward: rule[%d] requires listen and target", i)
		}
		proto := strings.ToLower(strings.TrimSpace(r.Proto))
		if proto == "" {
			proto = "tcp+udp"
		}
		if proto != "tcp" && proto != "udp" && proto != "tcp+udp" {
			return nil, nil, fmt.Errorf("forward: rule[%d] invalid proto %q (expected tcp, udp, or tcp+udp)", i, r.Proto)
		}
		key, ephemeral, err := canonicalListenKey(r.Listen)
		if err != nil {
			return nil, nil, fmt.Errorf("forward: rule[%d] invalid listen %q: %w", i, r.Listen, err)
		}
		r.Proto = proto

		if proto == "tcp" || proto == "tcp+udp" {
			if _, _, err := net.SplitHostPort(r.Target); err != nil {
				return nil, nil, fmt.Errorf("forward: rule[%d] invalid TCP target %q: %w", i, r.Target, err)
			}
			if !ephemeral {
				if seenTCP[key] {
					return nil, nil, fmt.Errorf("forward: rule[%d] duplicate TCP listen %q", i, r.Listen)
				}
				seenTCP[key] = true
			}
			nr := r
			if nr.MaxTCPConns <= 0 {
				nr.MaxTCPConns = defaultMaxTCPConns
			}
			tcpRules = append(tcpRules, normalizedRule{
				rule:      nr,
				key:       key,
				ephemeral: ephemeral,
			})
		}

		if proto == "udp" || proto == "tcp+udp" {
			resolved, err := net.ResolveUDPAddr("udp", r.Target)
			if err != nil {
				return nil, nil, fmt.Errorf("forward: rule[%d] invalid UDP target %q: %w", i, r.Target, err)
			}
			if !ephemeral {
				if seenUDP[key] {
					return nil, nil, fmt.Errorf("forward: rule[%d] duplicate UDP listen %q", i, r.Listen)
				}
				seenUDP[key] = true
			}
			nr := r
			idle := defaultUDPIdleTimeout
			if nr.IdleTimeoutSec > 0 {
				idle = time.Duration(nr.IdleTimeoutSec) * time.Second
			}
			if nr.MaxUDPSessions <= 0 {
				nr.MaxUDPSessions = defaultMaxUDPSessions
			}
			udpRules = append(udpRules, normalizedRule{
				rule:        nr,
				key:         key,
				ephemeral:   ephemeral,
				idle:        idle,
				resolvedUDP: resolved.AddrPort(),
			})
		}
	}
	return tcpRules, udpRules, nil
}

// NewManager validates rules and binds all requested TCP and UDP listeners.
func NewManager(rules []Rule, fwmark int, logger *slog.Logger) (*Manager, error) {
	if logger == nil {
		logger = slog.Default()
	}
	m := &Manager{
		logger: logger,
		fwmark: fwmark,
		dialer: net.Dialer{Timeout: tcpDialTimeout, KeepAlive: tcpKeepAlive},
	}

	tcpRules, udpRules, err := validateAndNormalizeRules(rules)
	if err != nil {
		return nil, err
	}

	newTCP, newUDP, err := m.bindForwarders(tcpRules, udpRules)
	if err != nil {
		return nil, err
	}
	m.tcpFwds = newTCP
	m.udpFwds = newUDP
	return m, nil
}

func (m *Manager) bindForwarders(tcpRules, udpRules []normalizedRule) ([]*tcpForwarder, []*udpForwarder, error) {
	var tcpOut []*tcpForwarder
	var udpOut []*udpForwarder
	cleanup := func() {
		for _, tf := range tcpOut {
			tf.close()
		}
		for _, uf := range udpOut {
			_ = uf.relay.Close()
		}
	}

	for _, nr := range tcpRules {
		ln, err := net.Listen("tcp", nr.rule.Listen)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("forward: TCP listen %q: %w", nr.rule.Listen, err)
		}
		boundKey, _, _ := canonicalListenKey(ln.Addr().String())
		ctx, cancel := context.WithCancel(context.Background())
		tcpOut = append(tcpOut, &tcpForwarder{
			key:      nr.key,
			boundKey: boundKey,
			ln:       ln,
			ctx:      ctx,
			cancel:   cancel,
			rule:     nr.rule,
			limit:    nr.rule.MaxTCPConns,
		})
	}

	for _, nr := range udpRules {
		ur, err := transport.NewUDPRelay(transport.UDPRelayConfig{
			ListenAddr:  nr.rule.Listen,
			TargetAddr:  nr.rule.Target,
			FWMark:      m.fwmark,
			IdleTimeout: nr.idle,
			MaxSessions: nr.rule.MaxUDPSessions,
			Logger:      m.logger.With("rule", nr.rule.Name, "proto", "udp"),
		})
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("forward: UDP listen %q: %w", nr.rule.Listen, err)
		}
		boundKey, _, _ := canonicalListenKey(ur.LocalAddr().String())
		udpOut = append(udpOut, &udpForwarder{
			key:      nr.key,
			boundKey: boundKey,
			rule:     nr.rule,
			idle:     nr.idle,
			relay:    ur,
		})
	}

	return tcpOut, udpOut, nil
}

// TCPAddrs returns bound TCP listener addresses.
func (m *Manager) TCPAddrs() []net.Addr {
	m.mu.RLock()
	defer m.mu.RUnlock()
	addrs := make([]net.Addr, 0, len(m.tcpFwds))
	for _, tf := range m.tcpFwds {
		addrs = append(addrs, tf.ln.Addr())
	}
	return addrs
}

// UDPAddrs returns bound UDP relay listener addresses.
func (m *Manager) UDPAddrs() []net.Addr {
	m.mu.RLock()
	defer m.mu.RUnlock()
	addrs := make([]net.Addr, 0, len(m.udpFwds))
	for _, uf := range m.udpFwds {
		addrs = append(addrs, uf.relay.LocalAddr())
	}
	return addrs
}

func (m *Manager) startTCPForwarder(tf *tcpForwarder) {
	r := tf.snapshotRule()
	m.logger.Info("TCP forwarder started", "name", r.Name, "listen", tf.ln.Addr().String(), "target", r.Target)
	tf.wg.Go(func() {
		m.acceptTCP(tf)
	})
}

func (m *Manager) startUDPForwarder(uf *udpForwarder) {
	m.logger.Info("UDP forwarder started", "name", uf.rule.Name, "listen", uf.relay.LocalAddr().String(), "target", uf.rule.Target)
	uf.relay.Start()
}

// Start launches all TCP accept loops and UDP relays.
func (m *Manager) Start() {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.closed || m.started {
		return
	}
	m.started = true
	m.mu.RLock()
	tcps := append([]*tcpForwarder(nil), m.tcpFwds...)
	udps := append([]*udpForwarder(nil), m.udpFwds...)
	m.mu.RUnlock()

	for _, tf := range tcps {
		m.startTCPForwarder(tf)
	}
	for _, uf := range udps {
		m.startUDPForwarder(uf)
	}
}

// Reload validates and atomically reconciles active TCP/UDP forwarders against rules.
// Unchanged listeners stay bound without dropping connections; target/limit updates apply
// in place; new listeners are bound before committing so any failure leaves active rules intact.
func (m *Manager) Reload(rules []Rule) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.closed {
		return errors.New("forward: manager closed")
	}

	// Phase 1: Validate and compute diff plan without mutating running state.
	tcpRules, udpRules, err := validateAndNormalizeRules(rules)
	if err != nil {
		return err
	}

	type tcpPlanItem struct {
		nr       normalizedRule
		existing *tcpForwarder
	}
	type udpPlanItem struct {
		nr       normalizedRule
		existing *udpForwarder
	}

	matchedTCP := make([]bool, len(m.tcpFwds))
	tcpPlan := make([]tcpPlanItem, len(tcpRules))
	var addTCPRules []normalizedRule
	var addTCPIdx []int
	for i, nr := range tcpRules {
		var match *tcpForwarder
		if !nr.ephemeral {
			for j, ex := range m.tcpFwds {
				if matchedTCP[j] {
					continue
				}
				if matchesListenKey(ex.key, ex.boundKey, nr.key) {
					matchedTCP[j] = true
					match = ex
					break
				}
			}
		}
		tcpPlan[i] = tcpPlanItem{nr: nr, existing: match}
		if match == nil {
			addTCPRules = append(addTCPRules, nr)
			addTCPIdx = append(addTCPIdx, i)
		}
	}

	matchedUDP := make([]bool, len(m.udpFwds))
	udpPlan := make([]udpPlanItem, len(udpRules))
	var addUDPRules []normalizedRule
	var addUDPIdx []int
	for i, nr := range udpRules {
		var match *udpForwarder
		if !nr.ephemeral {
			for j, ex := range m.udpFwds {
				if matchedUDP[j] {
					continue
				}
				if matchesListenKey(ex.key, ex.boundKey, nr.key) {
					matchedUDP[j] = true
					match = ex
					break
				}
			}
		}
		udpPlan[i] = udpPlanItem{nr: nr, existing: match}
		if match == nil {
			addUDPRules = append(addUDPRules, nr)
			addUDPIdx = append(addUDPIdx, i)
		}
	}

	// Phase 2: Bind all added listeners before committing any mutation.
	addedTCP, addedUDP, err := m.bindForwarders(addTCPRules, addUDPRules)
	if err != nil {
		return err
	}

	// Phase 3: Commit in-place updates, start additions, swap active slices, close removals.
	nextTCP := make([]*tcpForwarder, len(tcpPlan))
	updatedTCP := 0
	for i, item := range tcpPlan {
		if item.existing != nil {
			if item.existing.updateRule(item.nr.rule) {
				updatedTCP++
			}
			nextTCP[i] = item.existing
		}
	}
	for k, tf := range addedTCP {
		if m.started {
			m.startTCPForwarder(tf)
		}
		nextTCP[addTCPIdx[k]] = tf
	}

	nextUDP := make([]*udpForwarder, len(udpPlan))
	updatedUDP := 0
	for i, item := range udpPlan {
		if item.existing != nil {
			ex := item.existing
			changed := ex.rule.Name != item.nr.rule.Name ||
				ex.rule.Target != item.nr.rule.Target ||
				ex.idle != item.nr.idle ||
				ex.rule.MaxUDPSessions != item.nr.rule.MaxUDPSessions
			if changed {
				ex.relay.UpdateResolvedConfig(item.nr.resolvedUDP, item.nr.idle, item.nr.rule.MaxUDPSessions)
				updatedUDP++
			}
			ex.rule = item.nr.rule
			ex.idle = item.nr.idle
			nextUDP[i] = ex
		}
	}
	for k, uf := range addedUDP {
		if m.started {
			m.startUDPForwarder(uf)
		}
		nextUDP[addUDPIdx[k]] = uf
	}

	var removeTCP []*tcpForwarder
	for j, ex := range m.tcpFwds {
		if !matchedTCP[j] {
			removeTCP = append(removeTCP, ex)
		}
	}
	var removeUDP []*udpForwarder
	for j, ex := range m.udpFwds {
		if !matchedUDP[j] {
			removeUDP = append(removeUDP, ex)
		}
	}

	m.mu.Lock()
	m.tcpFwds = nextTCP
	m.udpFwds = nextUDP
	m.mu.Unlock()

	for _, tf := range removeTCP {
		tf.close()
	}
	for _, uf := range removeUDP {
		_ = uf.relay.Close()
	}

	if len(addedTCP) > 0 || updatedTCP > 0 || len(removeTCP) > 0 ||
		len(addedUDP) > 0 || updatedUDP > 0 || len(removeUDP) > 0 {
		m.logger.Info("port forwards reloaded",
			"added_tcp", len(addedTCP),
			"updated_tcp", updatedTCP,
			"removed_tcp", len(removeTCP),
			"added_udp", len(addedUDP),
			"updated_udp", updatedUDP,
			"removed_udp", len(removeUDP),
		)
	}
	return nil
}

// Close stops all listeners, active TCP relays, and UDP relays.
func (m *Manager) Close() error {
	m.opMu.Lock()
	if m.closed {
		m.opMu.Unlock()
		return nil
	}
	m.closed = true
	m.mu.Lock()
	tcps := m.tcpFwds
	udps := m.udpFwds
	m.tcpFwds = nil
	m.udpFwds = nil
	m.mu.Unlock()
	m.opMu.Unlock()

	for _, tf := range tcps {
		tf.close()
	}
	for _, uf := range udps {
		_ = uf.relay.Close()
	}
	return nil
}

func (m *Manager) acceptTCP(tf *tcpForwarder) {
	for {
		client, err := tf.ln.Accept()
		if err != nil {
			if tf.ctx.Err() != nil {
				return
			}
			r := tf.snapshotRule()
			m.logger.Warn("TCP accept error", "name", r.Name, "err", err)
			continue
		}
		rule, ok := tf.acquire()
		if !ok {
			_ = client.Close()
			m.logger.Warn("TCP forward connection limit reached", "name", rule.Name, "limit", rule.MaxTCPConns)
			continue
		}
		tf.wg.Go(func() {
			defer tf.release()
			m.pipeTCP(tf.ctx, client, rule)
		})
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

func (m *Manager) pipeTCP(ctx context.Context, client net.Conn, rule Rule) {
	defer client.Close()
	tuneTCP(client)

	upstream, err := m.dialer.DialContext(ctx, "tcp", rule.Target)
	if err != nil {
		if ctx.Err() == nil {
			m.logger.Debug("TCP dial target failed", "name", rule.Name, "target", rule.Target, "err", err)
		}
		return
	}
	defer upstream.Close()
	tuneTCP(upstream)

	stopClose := context.AfterFunc(ctx, func() {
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
