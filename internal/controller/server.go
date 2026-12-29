// Package controller runs Quiver's mTLS QUIC control plane, PCE loop, and HTTP inspection API.
package controller

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/dashboard"
	"github.com/soasurs/quiver/internal/pce"
	"github.com/soasurs/quiver/internal/pki"
	"github.com/soasurs/quiver/internal/transport"
	"github.com/soasurs/quiver/internal/version"
)

// Config defines the controller configuration file schema.
type Config struct {
	ListenAddr     string           `json:"listen_addr"`
	HTTPAddr       string           `json:"http_addr"`
	HTTPAuthToken  string           `json:"http_auth_token,omitempty"`
	CAPath         string           `json:"ca_path"`
	CertPath       string           `json:"cert_path"`
	KeyPath        string           `json:"key_path"`
	RevokedSerials []string         `json:"revoked_serials,omitempty"`
	WarmupSec      int              `json:"warmup_sec,omitzero"`
	HA             HAConfig         `json:"ha,omitzero"`
	Policy         PolicyConfig     `json:"policy"`
	Nodes          []pce.NodeSpec   `json:"nodes"`
	AllowedLinks   []pce.LinkSpec   `json:"allowed_links"`
	PathPolicies   []pce.PathPolicy `json:"path_policies,omitempty"`
}

// PolicyConfig is the JSON-friendly representation of pce.Policy.
type PolicyConfig struct {
	TailWeight        float64 `json:"tail_weight,omitzero"`
	JitterWeight      float64 `json:"jitter_weight,omitzero"`
	LossWeight        float64 `json:"loss_weight,omitzero"`
	MaxLossPct        float64 `json:"max_loss_pct,omitzero"`
	LoadWeight        float64 `json:"load_weight,omitzero"`
	HysteresisRatio   float64 `json:"hysteresis_ratio,omitzero"`
	DegradeConfirmSec int     `json:"degrade_confirm_sec,omitzero"`
	HoldDownSec       int     `json:"hold_down_sec,omitzero"`
}

func (pc PolicyConfig) toPCE() pce.Policy {
	p := pce.DefaultPolicy()
	if pc.TailWeight > 0 {
		p.TailWeight = pc.TailWeight
	}
	if pc.JitterWeight > 0 {
		p.JitterWeight = pc.JitterWeight
	}
	if pc.LossWeight > 0 {
		p.LossWeight = pc.LossWeight
	}
	if pc.MaxLossPct > 0 {
		p.MaxLossPct = pc.MaxLossPct
	}
	if pc.LoadWeight > 0 {
		p.LoadWeight = pc.LoadWeight
	}
	if pc.HysteresisRatio > 0 {
		p.HysteresisRatio = pc.HysteresisRatio
	}
	if pc.DegradeConfirmSec > 0 {
		p.DegradeConfirm = time.Duration(pc.DegradeConfirmSec) * time.Second
	}
	if pc.HoldDownSec > 0 {
		p.HoldDown = time.Duration(pc.HoldDownSec) * time.Second
	}
	return p
}

// ServerOptions supplies in-memory TLS materials and runtime settings.
type ServerOptions struct {
	ListenAddr     string
	HTTPAddr       string
	HTTPAuthToken  string
	CAPEM          []byte
	CertPEM        []byte
	KeyPEM         []byte
	RevokedSerials []string
	Warmup         time.Duration
	HA             HAConfig
	Policy         pce.Policy
	Nodes          []pce.NodeSpec
	AllowedLinks   []pce.LinkSpec
	PathPolicies   []pce.PathPolicy
	Logger         *slog.Logger
}

type agentSession struct {
	nodeID       uint8
	certSerial   string
	version      string
	connectedAt  time.Time
	remoteAddr   string
	stream       *quic.Stream
	conn         *quic.Conn
	ctx          context.Context
	cancel       context.CancelFunc
	writeMu      sync.Mutex
	pushMu       sync.Mutex
	pendingPeers *control.PeerSync
	pendingFIB   *control.FibPush
	notifyCh     chan struct{}
	pushedEp     atomic.Uint64
	ackEp        atomic.Uint64
}

func newAgentSession(parent context.Context, nodeID uint8, certSerial, agentVersion string, stream *quic.Stream, conn *quic.Conn) *agentSession {
	ctx, cancel := context.WithCancel(parent)
	remoteAddr := ""
	if conn != nil && conn.RemoteAddr() != nil {
		remoteAddr = conn.RemoteAddr().String()
	}
	return &agentSession{
		nodeID:      nodeID,
		certSerial:  certSerial,
		version:     agentVersion,
		connectedAt: time.Now(),
		remoteAddr:  remoteAddr,
		stream:      stream,
		conn:        conn,
		ctx:         ctx,
		cancel:      cancel,
		notifyCh:    make(chan struct{}, 1),
	}
}

func (s *agentSession) sendDirect(msgType string, payload any) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return control.WriteMessage(s.stream, msgType, payload)
}

func (s *agentSession) enqueuePeers(ps control.PeerSync) {
	s.pushMu.Lock()
	s.pendingPeers = &ps
	s.pushMu.Unlock()
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

func (s *agentSession) enqueueFIB(fp control.FibPush) {
	s.pushMu.Lock()
	s.pendingFIB = &fp
	s.pushMu.Unlock()
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

func (s *agentSession) writerLoop(logger *slog.Logger) {
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.notifyCh:
			for {
				s.pushMu.Lock()
				ps := s.pendingPeers
				s.pendingPeers = nil
				fp := s.pendingFIB
				s.pendingFIB = nil
				s.pushMu.Unlock()
				if ps == nil && fp == nil {
					break
				}
				if ps != nil {
					if err := s.sendDirect(control.MsgPeerSync, *ps); err != nil {
						logger.Warn("peer sync push failed", "node_id", s.nodeID, "err", err)
						s.cancel()
						_ = s.conn.CloseWithError(0, "write error")
						return
					}
				}
				if fp != nil {
					if err := s.sendDirect(control.MsgFibPush, *fp); err != nil {
						logger.Warn("fib push failed", "node_id", s.nodeID, "epoch", fp.Epoch, "err", err)
						s.cancel()
						_ = s.conn.CloseWithError(0, "write error")
						return
					}
				}
			}
		}
	}
}

// ReloadOptions supplies updated configuration and optional TLS materials for hot reload.
type ReloadOptions struct {
	CAPEM          []byte
	CertPEM        []byte
	KeyPEM         []byte
	HTTPAuthToken  *string
	RevokedSerials []string
	Policy         pce.Policy
	Nodes          []pce.NodeSpec
	AllowedLinks   []pce.LinkSpec
	PathPolicies   []pce.PathPolicy
}

// ReloadResult summarizes the outcome of a controller hot reload.
type ReloadResult struct {
	OK              bool     `json:"ok"`
	Nodes           int      `json:"nodes"`
	AllowedLinks    int      `json:"allowed_links"`
	PathPolicies    int      `json:"path_policies"`
	RevokedSerials  int      `json:"revoked_serials"`
	RemovedNodes    []int    `json:"removed_nodes,omitempty"`
	RevokedSessions []int    `json:"revoked_sessions,omitempty"`
	TLSUpdated      bool     `json:"tls_updated"`
	ConfigHash      string   `json:"config_hash,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

// Server manages connected agents, runs PCE recomputation, and serves the HTTP API.
type Server struct {
	opts      ServerOptions
	logger    *slog.Logger
	engine    *pce.Engine
	ha        *haManager
	tlsStore  *pki.DynamicServerTLS
	listener  *quic.Listener
	udpConn   *net.UDPConn
	transport *quic.Transport
	httpSrv   *http.Server
	httpLn    net.Listener

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	startedAt  time.Time
	epoch      atomic.Uint64
	configHash atomic.Pointer[string]
	authToken  atomic.Pointer[string]
	reloadFn   atomic.Pointer[func() (ReloadResult, error)]
	recompute  chan struct{}
	peerSyncCh chan struct{}
	history    *metricsHistory

	mu          sync.RWMutex
	caPEM       []byte
	certPEM     []byte
	keyPEM      []byte
	revoked     map[string]struct{}
	revokedList []string
	sessions    map[uint8]*agentSession
	lastFIB     map[uint8][]byte // serialized last FibPush entries per node to avoid redundant pushes
	lastPeers   map[uint8][]byte // serialized last PeerSync peers per node to avoid redundant pushes
}

// NewServer initializes the controller listeners without starting background loops.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.ListenAddr == "" {
		opts.ListenAddr = "0.0.0.0:9443"
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	revokedSet, err := pki.ParseSerialSet(opts.RevokedSerials)
	if err != nil {
		return nil, fmt.Errorf("controller: revoked serials: %w", err)
	}
	var revokedList []string
	if len(revokedSet) > 0 {
		revokedList = slices.Sorted(maps.Keys(revokedSet))
	}

	tlsStore, err := pki.NewDynamicServerTLS(opts.CAPEM, opts.CertPEM, opts.KeyPEM, pki.ControlALPN, pki.ClusterALPN)
	if err != nil {
		return nil, fmt.Errorf("controller: server TLS: %w", err)
	}
	udpAddr, err := net.ResolveUDPAddr("udp", opts.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("controller: resolve listen addr: %w", err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("controller: listen UDP %s: %w", opts.ListenAddr, err)
	}
	transport.SetControlQoS(udpConn)
	tr := &quic.Transport{Conn: udpConn}
	ln, err := tr.Listen(tlsStore.TLSConfig(), &quic.Config{
		KeepAlivePeriod: 10 * time.Second,
		MaxIdleTimeout:  30 * time.Second,
	})
	if err != nil {
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("controller: QUIC listen: %w", err)
	}

	engine := pce.NewEngine(opts.Policy)
	for _, n := range opts.Nodes {
		engine.UpsertNode(n)
	}
	if len(opts.AllowedLinks) > 0 {
		engine.SetAllowedLinks(opts.AllowedLinks)
	}
	if len(opts.PathPolicies) > 0 {
		if err := engine.SetPathPolicies(opts.PathPolicies); err != nil {
			_ = ln.Close()
			_ = tr.Close()
			_ = udpConn.Close()
			return nil, fmt.Errorf("controller: path policies: %w", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		opts:        opts,
		logger:      logger,
		engine:      engine,
		tlsStore:    tlsStore,
		listener:    ln,
		udpConn:     udpConn,
		transport:   tr,
		ctx:         ctx,
		cancel:      cancel,
		startedAt:   time.Now(),
		recompute:   make(chan struct{}, 1),
		peerSyncCh:  make(chan struct{}, 1),
		history:     newMetricsHistory(historyMaxPoints),
		caPEM:       slices.Clone(opts.CAPEM),
		certPEM:     slices.Clone(opts.CertPEM),
		keyPEM:      slices.Clone(opts.KeyPEM),
		revoked:     revokedSet,
		revokedList: revokedList,
		sessions:    make(map[uint8]*agentSession),
		lastFIB:     make(map[uint8][]byte),
		lastPeers:   make(map[uint8][]byte),
	}
	tok := opts.HTTPAuthToken
	s.authToken.Store(&tok)
	s.epoch.Store(uint64(time.Now().UnixMilli()))
	initHash := computeClusterConfigHash(engine.Policy(), opts.Nodes, opts.AllowedLinks, engine.SnapshotPathPolicies(), revokedList)
	s.configHash.Store(&initHash)

	ha, err := newHAManager(opts.HA, haHooks{
		getTLS: func() (caPEM, certPEM, keyPEM []byte) {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return s.caPEM, s.certPEM, s.keyPEM
		},
		isRevoked:    s.isSerialRevoked,
		epoch:        s.epoch.Load,
		manualDrains: s.engine.SnapshotManualDrains,
		configHash:   s.ConfigHash,
		onRoleChange: s.handleHARoleChange,
		onHeartbeat:  s.handleHAHeartbeat,
	}, logger)
	if err != nil {
		_ = ln.Close()
		_ = tr.Close()
		_ = udpConn.Close()
		cancel()
		return nil, err
	}
	s.ha = ha

	if opts.HTTPAddr != "" {
		var httpLn net.Listener
		var lnErr error
		if sockPath, isUnix := strings.CutPrefix(opts.HTTPAddr, "unix://"); isUnix {
			_ = os.Remove(sockPath)
			httpLn, lnErr = net.Listen("unix", sockPath)
			if lnErr == nil {
				if chmodErr := os.Chmod(sockPath, 0o600); chmodErr != nil {
					_ = httpLn.Close()
					lnErr = chmodErr
				}
			}
		} else {
			httpLn, lnErr = net.Listen("tcp", opts.HTTPAddr)
		}
		if lnErr != nil {
			_ = ln.Close()
			_ = tr.Close()
			_ = udpConn.Close()
			cancel()
			return nil, fmt.Errorf("controller: HTTP listen %s: %w", opts.HTTPAddr, lnErr)
		}
		s.httpLn = httpLn
		s.httpSrv = &http.Server{
			Handler:           s.buildHTTPMux(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
	}
	return s, nil
}

// ListenAddr returns the bound QUIC UDP address.
func (s *Server) ListenAddr() net.Addr {
	return s.udpConn.LocalAddr()
}

// HTTPAddr returns the bound HTTP API address, or nil if disabled.
func (s *Server) HTTPAddr() net.Addr {
	if s.httpLn == nil {
		return nil
	}
	return s.httpLn.Addr()
}

// Epoch returns the current controller FIB epoch.
func (s *Server) Epoch() uint64 {
	return s.epoch.Load()
}

// ConfigHash returns the SHA-256 hex digest of the canonical cluster configuration.
func (s *Server) ConfigHash() string {
	p := s.configHash.Load()
	if p == nil {
		return ""
	}
	return *p
}

// Start launches the QUIC accept loop, PCE loop, HA loop, and optional HTTP API.
func (s *Server) Start() {
	s.ha.start()
	s.wg.Go(s.acceptLoop)
	s.wg.Go(s.pceLoop)
	if s.httpSrv != nil && s.httpLn != nil {
		s.wg.Go(func() {
			if err := s.httpSrv.Serve(s.httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("HTTP server error", "err", err)
			}
		})
	}
}

// Close gracefully stops the controller and all agent sessions.
func (s *Server) Close() error {
	s.ha.stepDown("shutdown")
	s.ha.close()
	s.cancel()
	if s.httpSrv != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.httpSrv.Shutdown(shutCtx)
		shutCancel()
	}
	_ = s.listener.Close()

	s.mu.Lock()
	for id, sess := range s.sessions {
		sess.cancel()
		_ = sess.conn.CloseWithError(0, "controller shutdown")
		delete(s.sessions, id)
	}
	s.mu.Unlock()

	_ = s.transport.Close()
	_ = s.udpConn.Close()
	s.wg.Wait()
	return nil
}

// IsLeader reports whether this controller is currently the active leader (always true in standalone mode).
func (s *Server) IsLeader() bool {
	return s.ha.isLeader()
}

// HASnapshot returns the current HA role and peer health summary.
func (s *Server) HASnapshot() HASnapshot {
	return s.ha.snapshot()
}

func (s *Server) handleHARoleChange(isLeader bool, leaderID string, term uint64) {
	if isLeader {
		// Ensure epoch monotonically advances beyond anything observed while standby.
		if nowMs := uint64(time.Now().UnixMilli()); nowMs > s.epoch.Load() {
			s.epoch.Store(nowMs)
		} else {
			s.epoch.Add(1)
		}
		s.mu.Lock()
		clear(s.lastPeers)
		clear(s.lastFIB)
		s.mu.Unlock()
		s.triggerPeerSync()
		s.triggerRecompute()
		s.logger.Info("HA promoted to leader, scheduling full peer sync and FIB push", "leader_id", leaderID, "term", term)
	}
}

func (s *Server) handleHAHeartbeat(epoch uint64, manualDrains map[uint8]string) {
	for {
		cur := s.epoch.Load()
		if epoch <= cur {
			break
		}
		if s.epoch.CompareAndSwap(cur, epoch) {
			break
		}
	}
	if s.engine.SyncManualDrains(manualDrains, time.Now()) {
		s.triggerRecompute()
	}
}

// SetReloadFunc registers the callback used by POST /api/reload to re-read disk config.
func (s *Server) SetReloadFunc(fn func() (ReloadResult, error)) {
	if fn == nil {
		s.reloadFn.Store(nil)
		return
	}
	s.reloadFn.Store(&fn)
}

func (s *Server) isSerialRevoked(cert *x509.Certificate) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return pki.IsSerialRevoked(cert, s.revoked)
}

func (s *Server) currentRevokedList() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.revokedList)
}

// Reload atomically validates and applies updated TLS materials, CRL, auth token,
// and PCE topology/policy without restarting the controller or dropping unaffected sessions.
func (s *Server) Reload(opts ReloadOptions) (ReloadResult, error) {
	revokedSet, err := pki.ParseSerialSet(opts.RevokedSerials)
	if err != nil {
		return ReloadResult{}, fmt.Errorf("controller: reload revoked serials: %w", err)
	}
	var revokedList []string
	if len(revokedSet) > 0 {
		revokedList = slices.Sorted(maps.Keys(revokedSet))
	}

	updateTLS := len(opts.CAPEM) > 0 || len(opts.CertPEM) > 0 || len(opts.KeyPEM) > 0
	if updateTLS {
		if len(opts.CAPEM) == 0 || len(opts.CertPEM) == 0 || len(opts.KeyPEM) == 0 {
			return ReloadResult{}, errors.New("controller: reload TLS requires CA, cert, and key PEMs together")
		}
		if _, err := pki.NewDynamicServerTLS(opts.CAPEM, opts.CertPEM, opts.KeyPEM, pki.ControlALPN, pki.ClusterALPN); err != nil {
			return ReloadResult{}, fmt.Errorf("controller: reload TLS: %w", err)
		}
	}

	removedIDs, err := s.engine.ReloadConfig(opts.Policy, opts.Nodes, opts.AllowedLinks, opts.PathPolicies, time.Now())
	if err != nil {
		return ReloadResult{}, fmt.Errorf("controller: reload PCE config: %w", err)
	}

	if updateTLS {
		if err := s.tlsStore.Update(opts.CAPEM, opts.CertPEM, opts.KeyPEM); err != nil {
			return ReloadResult{}, fmt.Errorf("controller: swap TLS: %w", err)
		}
	}
	if opts.HTTPAuthToken != nil {
		tok := *opts.HTTPAuthToken
		s.authToken.Store(&tok)
	}

	removedSet := make(map[uint8]bool, len(removedIDs))
	for _, id := range removedIDs {
		removedSet[id] = true
	}

	type dropSess struct {
		sess   *agentSession
		reason string
	}
	var toDrop []dropSess
	var revokedIDs []uint8

	s.mu.Lock()
	if updateTLS {
		s.caPEM = slices.Clone(opts.CAPEM)
		s.certPEM = slices.Clone(opts.CertPEM)
		s.keyPEM = slices.Clone(opts.KeyPEM)
	}
	crlChanged := !slices.Equal(s.revokedList, revokedList)
	s.revoked = revokedSet
	s.revokedList = revokedList
	if crlChanged {
		clear(s.lastPeers)
	}
	// Force fresh FIB diff against new topology/policy.
	clear(s.lastFIB)

	for id, sess := range s.sessions {
		if removedSet[id] {
			delete(s.sessions, id)
			delete(s.lastFIB, id)
			delete(s.lastPeers, id)
			toDrop = append(toDrop, dropSess{sess: sess, reason: "node removed by reload"})
			continue
		}
		if sess.certSerial != "" {
			if _, hit := revokedSet[sess.certSerial]; hit {
				delete(s.sessions, id)
				delete(s.lastFIB, id)
				delete(s.lastPeers, id)
				s.engine.SetNodeOnline(id, false, time.Now())
				revokedIDs = append(revokedIDs, id)
				toDrop = append(toDrop, dropSess{sess: sess, reason: "certificate revoked"})
			}
		}
	}
	s.mu.Unlock()
	slices.Sort(revokedIDs)

	for _, d := range toDrop {
		d.sess.cancel()
		_ = d.sess.conn.CloseWithError(1, d.reason)
	}

	nextHash := computeClusterConfigHash(s.engine.Policy(), opts.Nodes, opts.AllowedLinks, s.engine.SnapshotPathPolicies(), revokedList)
	s.configHash.Store(&nextHash)
	s.ha.onConfigHashChanged()

	s.triggerPeerSync()
	s.triggerRecompute()

	res := ReloadResult{
		OK:              true,
		Nodes:           len(opts.Nodes),
		AllowedLinks:    len(opts.AllowedLinks),
		PathPolicies:    len(opts.PathPolicies),
		RevokedSerials:  len(revokedList),
		RemovedNodes:    uint8sToInts(removedIDs),
		RevokedSessions: uint8sToInts(revokedIDs),
		TLSUpdated:      updateTLS,
		ConfigHash:      nextHash,
	}
	s.logger.Info("controller config reloaded",
		"nodes", res.Nodes,
		"links", res.AllowedLinks,
		"path_policies", res.PathPolicies,
		"revoked_serials", res.RevokedSerials,
		"removed_nodes", res.RemovedNodes,
		"revoked_sessions", res.RevokedSessions,
		"tls_updated", res.TLSUpdated,
		"config_hash", shortConfigHash(nextHash),
	)
	return res, nil
}

// SetDrain updates a node's drain flag and triggers immediate PCE recomputation.
func (s *Server) SetDrain(nodeID uint8, drain bool, reason string) bool {
	ok := s.engine.SetDrain(nodeID, drain, reason, time.Now())
	if ok {
		s.triggerRecompute()
	}
	return ok
}

// SetAutoDrain updates a node's drain flag on behalf of the agent itself (e.g. graceful shutdown).
// Returns ok=false if the node is unknown or if undrain was refused due to a manual operator drain.
func (s *Server) SetAutoDrain(nodeID uint8, drain bool, reason string) bool {
	ok, changed := s.engine.SetAutoDrain(nodeID, drain, reason, time.Now())
	if changed {
		s.triggerRecompute()
	}
	return ok
}

func (s *Server) triggerRecompute() {
	select {
	case s.recompute <- struct{}{}:
	default:
	}
}

func (s *Server) triggerPeerSync() {
	select {
	case s.peerSyncCh <- struct{}{}:
	default:
	}
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.listener.Accept(s.ctx)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			s.logger.Warn("control accept error", "err", err)
			continue
		}
		s.wg.Go(func() {
			if conn.ConnectionState().TLS.NegotiatedProtocol == pki.ClusterALPN {
				s.ha.handleClusterConn(conn)
				return
			}
			s.handleConn(conn)
		})
	}
}

func (s *Server) handleConn(conn *quic.Conn) {
	stopClose := context.AfterFunc(s.ctx, func() {
		_ = conn.CloseWithError(0, "controller shutdown")
	})
	defer stopClose()

	state := conn.ConnectionState()
	if len(state.TLS.PeerCertificates) == 0 {
		_ = conn.CloseWithError(1, "missing client certificate")
		return
	}
	peerCert := state.TLS.PeerCertificates[0]
	if s.isSerialRevoked(peerCert) {
		s.logger.Warn("rejected revoked client certificate", "serial", pki.FormatSerial(peerCert.SerialNumber))
		_ = conn.CloseWithError(1, "certificate revoked")
		return
	}
	certNodeID, err := pki.ExtractNodeID(peerCert)
	if err != nil {
		_ = conn.CloseWithError(1, "invalid client certificate SAN")
		return
	}

	acceptCtx, acceptCancel := context.WithTimeout(s.ctx, 10*time.Second)
	stream, err := conn.AcceptStream(acceptCtx)
	acceptCancel()
	if err != nil {
		_ = conn.CloseWithError(1, "no control stream")
		return
	}

	env, err := control.ReadEnvelope(stream)
	if err != nil || env.Type != control.MsgRegister {
		_ = conn.CloseWithError(1, "expected register")
		return
	}
	reg, err := control.DecodePayload[control.RegisterReq](env)
	if err != nil {
		_ = conn.CloseWithError(1, "bad register payload")
		return
	}
	if reg.NodeID != certNodeID {
		_ = control.WriteMessage(stream, control.MsgRegisterResp, control.RegisterResp{
			Accepted: false,
			Reason:   "node_id does not match client certificate SAN",
		})
		_ = conn.CloseWithError(1, "node_id mismatch")
		return
	}

	if !s.engine.UpdateNodeRuntime(reg.NodeID, reg.Name, reg.Role, reg.Endpoint, reg.Prefixes) {
		s.logger.Warn("rejected unconfigured node registration", "node_id", reg.NodeID, "name", reg.Name)
		_ = control.WriteMessage(stream, control.MsgRegisterResp, control.RegisterResp{
			Accepted: false,
			Reason:   "node not configured on controller",
		})
		_ = conn.CloseWithError(1, "node not allowed")
		return
	}
	sess := newAgentSession(s.ctx, reg.NodeID, pki.FormatSerial(peerCert.SerialNumber), reg.Version, stream, conn)

	// Send MsgRegisterResp BEFORE publishing sess into s.sessions so no concurrent
	// PeerSync or FibPush can ever overtake MsgRegisterResp on the control stream.
	haRole, isLeader, leaderID, term := s.ha.leadership()
	var peers []control.PeerInfo
	var encPeers []byte
	if isLeader {
		peers = s.engine.PeersFor(reg.NodeID)
		encPeers, _ = json.Marshal(peers)
	}
	if err := sess.sendDirect(control.MsgRegisterResp, control.RegisterResp{
		Accepted:       true,
		Peers:          peers,
		Epoch:          s.epoch.Load(),
		RevokedSerials: s.currentRevokedList(),
		HARole:         haRole,
		IsLeader:       isLeader,
		LeaderID:       leaderID,
		Term:           term,
	}); err != nil {
		sess.cancel()
		_ = conn.CloseWithError(0, "register resp failed")
		return
	}

	s.mu.Lock()
	prev := s.sessions[reg.NodeID]
	s.sessions[reg.NodeID] = sess
	s.engine.SetNodeOnline(reg.NodeID, true, time.Now())
	delete(s.lastFIB, reg.NodeID)
	if encPeers != nil {
		s.lastPeers[reg.NodeID] = encPeers
	} else {
		delete(s.lastPeers, reg.NodeID)
	}
	s.mu.Unlock()
	if prev != nil {
		prev.cancel()
		_ = prev.conn.CloseWithError(0, "replaced")
	}

	s.wg.Go(func() {
		sess.writerLoop(s.logger)
	})
	s.logger.Info("agent registered", "node_id", reg.NodeID, "name", reg.Name, "role", reg.Role, "peers", len(peers))

	s.triggerPeerSync()
	s.triggerRecompute()

	defer func() {
		s.removeSession(sess)
		s.triggerRecompute()
	}()

	for {
		env, err := control.ReadEnvelope(stream)
		if err != nil {
			return
		}
		switch env.Type {
		case control.MsgLinkReport:
			rep, err := control.DecodePayload[control.LinkReport](env)
			if err != nil {
				continue
			}
			changedUp := s.engine.UpdateLinkReportAt(reg.NodeID, rep.Links, time.Now())
			if changedUp {
				s.triggerRecompute()
			}
		case control.MsgFibAck:
			ack, err := control.DecodePayload[control.FibAck](env)
			if err == nil && ack.NodeID == reg.NodeID {
				sess.ackEp.Store(ack.Epoch)
			}
		case control.MsgNodeDrain:
			nd, err := control.DecodePayload[control.NodeDrain](env)
			if err == nil {
				if nd.NodeID != reg.NodeID {
					s.logger.Warn("rejected unauthorized node_drain", "from_node", reg.NodeID, "target_node", nd.NodeID)
					continue
				}
				if !s.SetAutoDrain(nd.NodeID, nd.Drain, nd.Reason) && !nd.Drain {
					s.logger.Debug("ignored agent auto-undrain due to manual operator drain", "node_id", nd.NodeID)
				}
			}
		}
	}
}

func (s *Server) removeSession(sess *agentSession) {
	sess.cancel()
	s.mu.Lock()
	if cur := s.sessions[sess.nodeID]; cur == sess {
		delete(s.sessions, sess.nodeID)
		delete(s.lastFIB, sess.nodeID)
		delete(s.lastPeers, sess.nodeID)
		s.engine.SetNodeOnline(sess.nodeID, false, time.Now())
	}
	s.mu.Unlock()
	_ = sess.conn.CloseWithError(0, "disconnected")
	s.logger.Info("agent disconnected", "node_id", sess.nodeID)
}

func (s *Server) syncChangedPeers() {
	if !s.ha.isLeader() {
		return
	}
	s.mu.RLock()
	active := make([]*agentSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		active = append(active, sess)
	}
	s.mu.RUnlock()
	if len(active) == 0 {
		return
	}

	type encodedPeer struct {
		sess    *agentSession
		peers   []control.PeerInfo
		encoded []byte
	}
	candidates := make([]encodedPeer, 0, len(active))
	for _, sess := range active {
		peers := s.engine.PeersFor(sess.nodeID)
		enc, err := json.Marshal(peers)
		if err != nil {
			continue
		}
		candidates = append(candidates, encodedPeer{sess: sess, peers: peers, encoded: enc})
	}

	var toSend []encodedPeer
	s.mu.Lock()
	for _, c := range candidates {
		if cur := s.sessions[c.sess.nodeID]; cur != c.sess {
			continue
		}
		if prev, ok := s.lastPeers[c.sess.nodeID]; ok && string(prev) == string(c.encoded) {
			continue
		}
		s.lastPeers[c.sess.nodeID] = c.encoded
		toSend = append(toSend, c)
	}
	s.mu.Unlock()

	revokedList := s.currentRevokedList()
	for _, c := range toSend {
		c.sess.enqueuePeers(control.PeerSync{
			Peers:          c.peers,
			RevokedSerials: revokedList,
		})
	}
}

func (s *Server) pceLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	var warmupCh <-chan time.Time
	var warmupTimer *time.Timer
	if s.opts.Warmup > 0 {
		warmupTimer = time.NewTimer(s.opts.Warmup)
		warmupCh = warmupTimer.C
		defer warmupTimer.Stop()
	}

	var debounceCh <-chan time.Time
	var debounceTimer *time.Timer
	stopDebounce := func() {
		if debounceTimer != nil {
			debounceTimer.Stop()
			debounceTimer = nil
			debounceCh = nil
		}
	}
	defer stopDebounce()

	ticks := 0
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-warmupCh:
			warmupCh = nil
			s.syncChangedPeers()
			s.runRecompute()
			s.history.Record(time.Now(), s.engine.SnapshotLinks())
		case <-s.peerSyncCh:
			if debounceTimer == nil {
				debounceTimer = time.NewTimer(20 * time.Millisecond)
				debounceCh = debounceTimer.C
			}
		case <-debounceCh:
			stopDebounce()
			s.syncChangedPeers()
		case <-s.recompute:
			s.runRecompute()
		case now := <-ticker.C:
			s.runRecompute()
			ticks++
			if ticks%5 == 0 {
				s.history.Record(now, s.engine.SnapshotLinks())
			}
		}
	}
}

func (s *Server) runRecompute() {
	if s.opts.Warmup > 0 && time.Since(s.startedAt) < s.opts.Warmup {
		return
	}
	fibs, events := s.engine.ComputeAll(time.Now())
	for _, ev := range events {
		s.logger.Info("route switched",
			"src", ev.SrcNode,
			"dst", ev.DstNode,
			"old", formatPath(ev.OldPath),
			"new", formatPath(ev.NewPath),
			"reason", ev.Reason,
		)
	}

	// Standby controllers run PCE locally for dashboard visibility only;
	// they never advance the global epoch or push FIB/PeerSync to agents.
	if !s.ha.isLeader() {
		return
	}

	s.mu.RLock()
	type fibCandidate struct {
		sess    *agentSession
		entries []control.FibEntry
		encoded []byte
	}
	var candidates []fibCandidate
	for id, entries := range fibs {
		sess := s.sessions[id]
		if sess == nil {
			continue
		}
		if entries == nil {
			entries = []control.FibEntry{}
		}
		candidates = append(candidates, fibCandidate{sess: sess, entries: entries})
	}
	s.mu.RUnlock()

	for i := range candidates {
		enc, err := json.Marshal(candidates[i].entries)
		if err == nil {
			candidates[i].encoded = enc
		}
	}

	var pushes []fibCandidate
	var nextEpoch uint64
	s.mu.Lock()
	for _, c := range candidates {
		if c.encoded == nil {
			continue
		}
		if cur := s.sessions[c.sess.nodeID]; cur != c.sess {
			continue
		}
		if prev, ok := s.lastFIB[c.sess.nodeID]; ok && string(prev) == string(c.encoded) {
			continue
		}
		pushes = append(pushes, c)
	}
	if len(pushes) > 0 {
		nextEpoch = s.epoch.Add(1)
		for _, p := range pushes {
			s.lastFIB[p.sess.nodeID] = p.encoded
		}
	}
	s.mu.Unlock()

	for _, p := range pushes {
		p.sess.pushedEp.Store(nextEpoch)
		p.sess.enqueueFIB(control.FibPush{
			Epoch:   nextEpoch,
			Entries: p.entries,
		})
	}

	// Push PeerSync updates whenever PCE changes active_family (or peer endpoints).
	s.syncChangedPeers()
}

func (s *Server) checkHTTPAuth(r *http.Request) bool {
	tokPtr := s.authToken.Load()
	expected := ""
	if tokPtr != nil {
		expected = *tokPtr
	}
	if expected == "" {
		return true
	}
	auth := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.checkHTTPAuth(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (s *Server) buildHTTPMux() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkHTTPAuth(r) {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		s.mu.RLock()
		connected := len(s.sessions)
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":               true,
			"epoch":            s.epoch.Load(),
			"connected_agents": connected,
			"ha":               s.ha.snapshot(),
		})
	})

	mux.HandleFunc("GET /api/topology", s.requireAuth(func(w http.ResponseWriter, _ *http.Request) {
		type jsonAgentMeta struct {
			Version     string    `json:"version,omitempty"`
			ConnectedAt time.Time `json:"connected_at"`
			RemoteAddr  string    `json:"remote_addr,omitempty"`
		}
		s.mu.RLock()
		onlineIDs := slices.Sorted(maps.Keys(s.sessions))
		ackMap := make(map[uint8]uint64, len(s.sessions))
		pushedMap := make(map[uint8]uint64, len(s.sessions))
		agentMeta := make(map[uint8]jsonAgentMeta, len(s.sessions))
		for id, sess := range s.sessions {
			ackMap[id] = sess.ackEp.Load()
			pushedMap[id] = sess.pushedEp.Load()
			agentMeta[id] = jsonAgentMeta{
				Version:     sess.version,
				ConnectedAt: sess.connectedAt,
				RemoteAddr:  sess.remoteAddr,
			}
		}
		s.mu.RUnlock()

		type jsonPath struct {
			SrcNode uint8   `json:"src_node"`
			DstNode uint8   `json:"dst_node"`
			Primary []int   `json:"primary,omitempty"`
			Backup  []int   `json:"backup,omitempty"`
			Cost    float64 `json:"cost"`
		}
		rawPaths := s.engine.SnapshotPaths()
		paths := make([]jsonPath, 0, len(rawPaths))
		for _, p := range rawPaths {
			paths = append(paths, jsonPath{
				SrcNode: p.SrcNode,
				DstNode: p.DstNode,
				Primary: uint8sToInts(p.Primary),
				Backup:  uint8sToInts(p.Backup),
				Cost:    p.Cost,
			})
		}

		pol := s.engine.Policy()
		now := time.Now()
		writeJSON(w, http.StatusOK, map[string]any{
			"controller_version":    version.Version,
			"controller_commit":     version.Commit,
			"controller_started_at": s.startedAt,
			"epoch":                 s.epoch.Load(),
			"ha":                    s.ha.snapshot(),
			"online_nodes":          uint8sToInts(onlineIDs),
			"auto_drained_nodes":    uint8sToInts(s.engine.SnapshotAutoDrained()),
			"suspected_nodes":       uint8sToInts(s.engine.SnapshotSuspected(now)),
			"ack_epochs":            ackMap,
			"pushed_epochs":         pushedMap,
			"agent_meta":            agentMeta,
			"policy": map[string]any{
				"tail_weight":         pol.TailWeight,
				"jitter_weight":       pol.JitterWeight,
				"loss_weight":         pol.LossWeight,
				"max_loss_pct":        pol.MaxLossPct,
				"load_weight":         pol.LoadWeight,
				"hysteresis_ratio":    pol.HysteresisRatio,
				"degrade_confirm_sec": int(pol.DegradeConfirm / time.Second),
				"hold_down_sec":       int(pol.HoldDown / time.Second),
			},
			"nodes":           s.engine.SnapshotNodes(),
			"links":           s.engine.SnapshotLinks(),
			"active_families": s.engine.SnapshotActiveFamilies(),
			"path_policies":   s.engine.SnapshotPathPolicies(),
			"paths":           paths,
		})
	}))

	mux.HandleFunc("GET /api/history", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		windowSec := 1800
		if raw := r.URL.Query().Get("window"); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid window"})
				return
			}
			windowSec = min(max(v, 60), 3600)
		}
		now := time.Now()
		resp := map[string]any{
			"window_sec": windowSec,
			"total":      s.history.SnapshotTotal(now, windowSec),
		}
		if rawPair := r.URL.Query().Get("pair"); rawPair != "" {
			aStr, bStr, ok := strings.Cut(rawPair, "-")
			aVal, errA := strconv.ParseUint(aStr, 10, 8)
			bVal, errB := strconv.ParseUint(bStr, 10, 8)
			if !ok || errA != nil || errB != nil || aVal == 0 || aVal == 255 || bVal == 0 || bVal == 255 || aVal == bVal {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid pair"})
				return
			}
			resp["series"] = s.history.SnapshotPair(now, uint8(aVal), uint8(bVal), windowSec)
		}
		writeJSON(w, http.StatusOK, resp)
	}))

	mux.HandleFunc("GET /api/events", s.requireAuth(func(w http.ResponseWriter, _ *http.Request) {
		type jsonEvent struct {
			Timestamp time.Time `json:"timestamp"`
			SrcNode   uint8     `json:"src_node"`
			DstNode   uint8     `json:"dst_node"`
			OldPath   []int     `json:"old_path,omitempty"`
			NewPath   []int     `json:"new_path,omitempty"`
			Reason    string    `json:"reason"`
		}
		rawEvents := s.engine.SnapshotEvents()
		events := make([]jsonEvent, 0, len(rawEvents))
		for _, ev := range rawEvents {
			events = append(events, jsonEvent{
				Timestamp: ev.Timestamp,
				SrcNode:   ev.SrcNode,
				DstNode:   ev.DstNode,
				OldPath:   uint8sToInts(ev.OldPath),
				NewPath:   uint8sToInts(ev.NewPath),
				Reason:    ev.Reason,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"events": events,
		})
	}))

	mux.HandleFunc("POST /api/nodes/{id}/drain", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		_, isLeader, leaderID, _ := s.ha.leadership()
		if !isLeader {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":     "controller is standby",
				"leader_id": leaderID,
			})
			return
		}
		idVal, err := strconv.ParseUint(r.PathValue("id"), 10, 8)
		if err != nil || idVal == 0 || idVal == 255 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid node id"})
			return
		}
		var req struct {
			Drain  bool   `json:"drain"`
			Reason string `json:"reason,omitempty"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		if err := json.UnmarshalRead(r.Body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if !s.SetDrain(uint8(idVal), req.Drain, req.Reason) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "node not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"node_id": idVal,
			"drain":   req.Drain,
		})
	}))

	mux.HandleFunc("POST /api/ha/stepdown", s.requireAuth(func(w http.ResponseWriter, _ *http.Request) {
		if !s.ha.enabled() {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "ha is not enabled"})
			return
		}
		stepped := s.ha.stepDown("api request")
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"stepped_down": stepped,
			"ha":           s.ha.snapshot(),
		})
	}))

	mux.HandleFunc("POST /api/reload", s.requireAuth(func(w http.ResponseWriter, _ *http.Request) {
		fnPtr := s.reloadFn.Load()
		if fnPtr == nil || *fnPtr == nil {
			writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "reload callback not configured"})
			return
		}
		res, err := (*fnPtr)()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	}))

	mux.Handle("/", dashboard.Handler())

	return mux
}

func uint8sToInts(in []uint8) []int {
	if len(in) == 0 {
		return nil
	}
	out := make([]int, len(in))
	for i, v := range in {
		out[i] = int(v)
	}
	return out
}

func formatPath(path []uint8) string {
	if len(path) == 0 {
		return "[]"
	}
	var b strings.Builder
	b.WriteByte('[')
	for i, id := range path {
		if i > 0 {
			b.WriteString("->")
		}
		b.WriteString(strconv.Itoa(int(id)))
	}
	b.WriteByte(']')
	return b.String()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v, jsontext.WithIndent("  "))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// LoadTLSFromConfig reads CA, certificate, and key PEM files from disk.
func LoadTLSFromConfig(cfg Config) (caPEM, certPEM, keyPEM []byte, err error) {
	caPEM, err = loadFile(cfg.CAPath)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM, keyPEM, err = pki.LoadPEM(cfg.CertPath, cfg.KeyPath)
	if err != nil {
		return nil, nil, nil, err
	}
	return caPEM, certPEM, keyPEM, nil
}

func loadFile(path string) ([]byte, error) {
	b, _, err := pki.LoadPEM(path, path)
	return b, err
}

// ToServerOptions converts a disk Config and PEM bytes into ServerOptions.
func (c Config) ToServerOptions(caPEM, certPEM, keyPEM []byte, logger *slog.Logger) ServerOptions {
	warmup := 15 * time.Second
	if c.WarmupSec > 0 {
		warmup = time.Duration(c.WarmupSec) * time.Second
	}
	return ServerOptions{
		ListenAddr:     c.ListenAddr,
		HTTPAddr:       c.HTTPAddr,
		HTTPAuthToken:  c.HTTPAuthToken,
		CAPEM:          caPEM,
		CertPEM:        certPEM,
		KeyPEM:         keyPEM,
		RevokedSerials: c.RevokedSerials,
		Warmup:         warmup,
		HA:             c.HA,
		Policy:         c.Policy.toPCE(),
		Nodes:          c.Nodes,
		AllowedLinks:   c.AllowedLinks,
		PathPolicies:   c.PathPolicies,
		Logger:         logger,
	}
}

// Ensure tls import unused warning never happens if refactored; verify pki TLS helper stays linked.
var _ = (*tls.Config)(nil)
