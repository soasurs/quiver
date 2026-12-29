package controller

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/pki"
)

const (
	HARoleStandalone = "standalone"
	HARoleLeader     = "leader"
	HARoleStandby    = "standby"

	defaultHALeaseMs     = 6000
	defaultHAHeartbeatMs = 1500
)

// HAPeerConfig defines a remote controller participating in quorum HA.
type HAPeerConfig struct {
	ID       string `json:"id"`
	Addr     string `json:"addr"`
	Priority int    `json:"priority,omitzero"`
}

// HAConfig configures multi-controller quorum High Availability.
type HAConfig struct {
	Enabled     bool           `json:"enabled"`
	ID          string         `json:"id,omitempty"`
	Priority    int            `json:"priority,omitzero"`
	Peers       []HAPeerConfig `json:"peers,omitempty"`
	LeaseMs     int            `json:"lease_ms,omitzero"`
	HeartbeatMs int            `json:"heartbeat_ms,omitzero"`
}

// HAPeerStatus reports observed health of a peer controller.
type HAPeerStatus struct {
	ID          string    `json:"id"`
	Addr        string    `json:"addr"`
	Priority    int       `json:"priority,omitzero"`
	Healthy     bool      `json:"healthy"`
	LastSeen    time.Time `json:"last_seen,omitzero"`
	ConfigHash  string    `json:"config_hash,omitempty"`
	ConfigDrift bool      `json:"config_drift,omitzero"`
}

// HASnapshot is the JSON-friendly HA status returned by HTTP APIs.
type HASnapshot struct {
	Enabled     bool           `json:"enabled"`
	ID          string         `json:"id,omitempty"`
	Role        string         `json:"role"`
	LeaderID    string         `json:"leader_id,omitempty"`
	Term        uint64         `json:"term,omitzero"`
	Quorum      int            `json:"quorum,omitzero"`
	Priority    int            `json:"priority,omitzero"`
	ConfigHash  string         `json:"config_hash,omitempty"`
	ConfigDrift bool           `json:"config_drift,omitzero"`
	Peers       []HAPeerStatus `json:"peers,omitempty"`
}

type haHooks struct {
	getTLS       func() (caPEM, certPEM, keyPEM []byte)
	isRevoked    func(cert *x509.Certificate) bool
	epoch        func() uint64
	manualDrains func() map[uint8]string
	configHash   func() string
	onRoleChange func(isLeader bool, leaderID string, term uint64)
	onHeartbeat  func(epoch uint64, manualDrains map[uint8]string)
}

type haDriftLog struct {
	peerID    string
	localHash string
	peerHash  string
	resolved  bool
}

type haManager struct {
	cfg        HAConfig
	hooks      haHooks
	logger     *slog.Logger
	quorum     int
	lease      time.Duration
	heartbeat  time.Duration
	knownPeers map[string]bool

	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	wakeCh  chan struct{}
	forceHB atomic.Bool

	mu               sync.RWMutex
	role             string
	term             uint64
	leaderID         string
	leaderLeaseUntil time.Time
	votedFor         string
	suppressUntil    time.Time
	peerAck          map[string]time.Time
	peerSeen         map[string]time.Time
	peerConfigHash   map[string]string
	peerHashSeen     map[string]time.Time
	peerDriftSig     map[string]string

	connMu    sync.Mutex
	peerConns map[string]*quic.Conn
	peerUDPs  map[string]*net.UDPConn
	peerTrs   map[string]*quic.Transport
}

func newHAManager(cfg HAConfig, hooks haHooks, logger *slog.Logger) (*haManager, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if !cfg.Enabled {
		return &haManager{
			cfg:    cfg,
			hooks:  hooks,
			logger: logger,
			role:   HARoleStandalone,
		}, nil
	}
	if cfg.ID == "" {
		return nil, errors.New("controller: ha.id is required when ha.enabled=true")
	}
	seen := map[string]bool{cfg.ID: true}
	for _, p := range cfg.Peers {
		if p.ID == "" || p.Addr == "" {
			return nil, errors.New("controller: ha.peers entries require id and addr")
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("controller: duplicate ha peer id %q", p.ID)
		}
		seen[p.ID] = true
	}

	leaseMs := cfg.LeaseMs
	if leaseMs <= 0 {
		leaseMs = defaultHALeaseMs
	}
	hbMs := cfg.HeartbeatMs
	if hbMs <= 0 {
		hbMs = defaultHAHeartbeatMs
	}
	if hbMs >= leaseMs {
		return nil, fmt.Errorf("controller: ha.heartbeat_ms (%d) must be less than ha.lease_ms (%d)", hbMs, leaseMs)
	}

	ctx, cancel := context.WithCancel(context.Background())
	quorum := (1+len(cfg.Peers))/2 + 1
	knownPeers := make(map[string]bool, len(cfg.Peers))
	for _, p := range cfg.Peers {
		knownPeers[p.ID] = true
	}

	return &haManager{
		cfg:            cfg,
		hooks:          hooks,
		logger:         logger.With("component", "ha", "ha_id", cfg.ID),
		quorum:         quorum,
		lease:          time.Duration(leaseMs) * time.Millisecond,
		heartbeat:      time.Duration(hbMs) * time.Millisecond,
		knownPeers:     knownPeers,
		ctx:            ctx,
		cancel:         cancel,
		wakeCh:         make(chan struct{}, 1),
		role:           HARoleStandby,
		peerAck:        make(map[string]time.Time, len(cfg.Peers)),
		peerSeen:       make(map[string]time.Time, len(cfg.Peers)),
		peerConfigHash: make(map[string]string, len(cfg.Peers)),
		peerHashSeen:   make(map[string]time.Time, len(cfg.Peers)),
		peerDriftSig:   make(map[string]string, len(cfg.Peers)),
		peerConns:      make(map[string]*quic.Conn, len(cfg.Peers)),
		peerUDPs:       make(map[string]*net.UDPConn, len(cfg.Peers)),
		peerTrs:        make(map[string]*quic.Transport, len(cfg.Peers)),
	}, nil
}

func (h *haManager) enabled() bool {
	return h.cfg.Enabled
}

func (h *haManager) start() {
	if !h.cfg.Enabled {
		return
	}
	h.wg.Go(h.runLoop)
}

func (h *haManager) close() {
	if !h.cfg.Enabled {
		return
	}
	h.cancel()
	h.connMu.Lock()
	for id, conn := range h.peerConns {
		_ = conn.CloseWithError(0, "ha shutdown")
		delete(h.peerConns, id)
	}
	for id, tr := range h.peerTrs {
		_ = tr.Close()
		delete(h.peerTrs, id)
	}
	for id, u := range h.peerUDPs {
		_ = u.Close()
		delete(h.peerUDPs, id)
	}
	h.connMu.Unlock()
	h.wg.Wait()
}

func (h *haManager) isLeader() bool {
	if !h.cfg.Enabled {
		return true
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.role == HARoleLeader
}

func (h *haManager) leadership() (role string, isLeader bool, leaderID string, term uint64) {
	if !h.cfg.Enabled {
		return HARoleStandalone, true, "", 0
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.role, h.role == HARoleLeader, h.leaderID, h.term
}

func (h *haManager) localConfigHash() string {
	if h.hooks.configHash == nil {
		return ""
	}
	return h.hooks.configHash()
}

func (h *haManager) recordPeerHashLocked(peerID, peerHash, localHash string, now time.Time) (haDriftLog, bool) {
	if peerID == "" || peerID == h.cfg.ID || !h.knownPeers[peerID] || peerHash == "" {
		return haDriftLog{}, false
	}
	h.peerConfigHash[peerID] = peerHash
	h.peerHashSeen[peerID] = now

	if localHash == "" {
		return haDriftLog{}, false
	}
	if peerHash != localHash {
		sig := localHash + "|" + peerHash
		if h.peerDriftSig[peerID] != sig {
			h.peerDriftSig[peerID] = sig
			return haDriftLog{peerID: peerID, localHash: localHash, peerHash: peerHash}, true
		}
		return haDriftLog{}, false
	}
	if h.peerDriftSig[peerID] != "" {
		delete(h.peerDriftSig, peerID)
		return haDriftLog{peerID: peerID, localHash: localHash, resolved: true}, true
	}
	return haDriftLog{}, false
}

func (h *haManager) emitDriftLogs(logs []haDriftLog) {
	for _, ev := range logs {
		if ev.resolved {
			h.logger.Info("HA config drift resolved with peer",
				"peer_id", ev.peerID,
				"config_hash", shortConfigHash(ev.localHash),
			)
			continue
		}
		h.logger.Warn("HA config drift detected with peer",
			"peer_id", ev.peerID,
			"local_hash", shortConfigHash(ev.localHash),
			"peer_hash", shortConfigHash(ev.peerHash),
		)
	}
}

func (h *haManager) onConfigHashChanged() {
	if !h.cfg.Enabled {
		return
	}
	localHash := h.localConfigHash()
	now := time.Now()
	var logs []haDriftLog
	isLeader := false

	h.mu.Lock()
	for _, p := range h.cfg.Peers {
		seen := h.peerHashSeen[p.ID]
		if seen.IsZero() || now.Sub(seen) >= h.lease {
			continue
		}
		peerHash := h.peerConfigHash[p.ID]
		if peerHash == "" {
			continue
		}
		if localHash == "" {
			continue
		}
		if peerHash != localHash {
			sig := localHash + "|" + peerHash
			if h.peerDriftSig[p.ID] != sig {
				h.peerDriftSig[p.ID] = sig
				logs = append(logs, haDriftLog{peerID: p.ID, localHash: localHash, peerHash: peerHash})
			}
		} else if h.peerDriftSig[p.ID] != "" {
			delete(h.peerDriftSig, p.ID)
			logs = append(logs, haDriftLog{peerID: p.ID, localHash: localHash, resolved: true})
		}
	}
	isLeader = h.role == HARoleLeader
	h.mu.Unlock()

	h.emitDriftLogs(logs)
	if isLeader {
		h.forceHB.Store(true)
		h.wake()
	}
}

func (h *haManager) snapshot() HASnapshot {
	localHash := h.localConfigHash()
	if !h.cfg.Enabled {
		return HASnapshot{
			Enabled:    false,
			Role:       HARoleStandalone,
			ConfigHash: localHash,
		}
	}
	now := time.Now()
	h.mu.RLock()
	snap := HASnapshot{
		Enabled:    true,
		ID:         h.cfg.ID,
		Role:       h.role,
		LeaderID:   h.leaderID,
		Term:       h.term,
		Quorum:     h.quorum,
		Priority:   h.cfg.Priority,
		ConfigHash: localHash,
		Peers:      make([]HAPeerStatus, 0, len(h.cfg.Peers)),
	}
	for _, p := range h.cfg.Peers {
		seen := h.peerSeen[p.ID]
		healthy := !seen.IsZero() && now.Sub(seen) < h.lease
		ps := HAPeerStatus{
			ID:       p.ID,
			Addr:     p.Addr,
			Priority: p.Priority,
			Healthy:  healthy,
			LastSeen: seen,
		}
		hashSeen := h.peerHashSeen[p.ID]
		if !hashSeen.IsZero() && now.Sub(hashSeen) < h.lease {
			if ph := h.peerConfigHash[p.ID]; ph != "" {
				ps.ConfigHash = ph
				if localHash != "" && ph != localHash {
					ps.ConfigDrift = true
					snap.ConfigDrift = true
				}
			}
		}
		snap.Peers = append(snap.Peers, ps)
	}
	h.mu.RUnlock()
	return snap
}

func (h *haManager) wake() {
	select {
	case h.wakeCh <- struct{}{}:
	default:
	}
}

func (h *haManager) priorityDelay() time.Duration {
	rank := 0
	for _, p := range h.cfg.Peers {
		if p.Priority > h.cfg.Priority || (p.Priority == h.cfg.Priority && p.ID < h.cfg.ID) {
			rank++
		}
	}
	step := max(h.heartbeat/3, 40*time.Millisecond)
	jitterMax := max(int64(step/3), 1)
	jitter := time.Duration(rand.Int64N(jitterMax))
	return time.Duration(rank)*step + jitter
}

func (h *haManager) runLoop() {
	// Give peers a brief window to discover an existing leader on cold start,
	// weighted by priority so the highest-priority healthy node wins first.
	startupWait := h.priorityDelay()
	if startupWait > 0 {
		t := time.NewTimer(startupWait)
		select {
		case <-h.ctx.Done():
			t.Stop()
			return
		case <-h.wakeCh:
			t.Stop()
		case <-t.C:
		}
	}

	tickInterval := max(h.heartbeat/4, 25*time.Millisecond)
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	var lastHB time.Time
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-h.wakeCh:
		case <-ticker.C:
		}

		now := time.Now()
		h.mu.RLock()
		role := h.role
		leaseUntil := h.leaderLeaseUntil
		suppressUntil := h.suppressUntil
		h.mu.RUnlock()

		if role == HARoleLeader {
			if h.forceHB.Swap(false) || lastHB.IsZero() || now.Sub(lastHB) >= h.heartbeat {
				lastHB = now
				h.sendHeartbeats()
			}
			h.checkLeaderQuorum(time.Now())
			continue
		}

		lastHB = time.Time{}
		if now.Before(leaseUntil) || now.Before(suppressUntil) {
			continue
		}
		h.attemptElection()
	}
}

func (h *haManager) attemptElection() {
	// Wait priority-weighted offset before starting an election after lease expiry.
	if delay := h.priorityDelay(); delay > 0 {
		t := time.NewTimer(delay)
		select {
		case <-h.ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}

	now := time.Now()
	h.mu.Lock()
	if h.role == HARoleLeader || now.Before(h.leaderLeaseUntil) || now.Before(h.suppressUntil) {
		h.mu.Unlock()
		return
	}
	h.term++
	myTerm := h.term
	h.votedFor = h.cfg.ID
	h.leaderID = ""
	h.mu.Unlock()

	if h.quorum == 1 {
		h.promote(myTerm, nil)
		return
	}

	type voteResult struct {
		peerID  string
		granted bool
		term    uint64
	}
	resCh := make(chan voteResult, len(h.cfg.Peers))
	req := control.HAVoteReq{
		Term:        myTerm,
		CandidateID: h.cfg.ID,
		Priority:    h.cfg.Priority,
	}

	rpcTimeout := min(h.heartbeat, 1*time.Second)
	for _, peer := range h.cfg.Peers {
		go func(p HAPeerConfig) {
			ctx, cancel := context.WithTimeout(h.ctx, rpcTimeout)
			defer cancel()
			env, err := h.callPeer(ctx, p, control.MsgHAVoteReq, req, true)
			if err != nil {
				resCh <- voteResult{peerID: p.ID}
				return
			}
			resp, err := control.DecodePayload[control.HAVoteResp](env)
			if err != nil {
				resCh <- voteResult{peerID: p.ID}
				return
			}
			resCh <- voteResult{peerID: p.ID, granted: resp.Granted, term: resp.Term}
		}(peer)
	}

	votes := 1 // self
	var grantedBy []string
	var maxTerm uint64
	for range len(h.cfg.Peers) {
		vr := <-resCh
		if vr.term > 0 {
			h.mu.Lock()
			h.peerSeen[vr.peerID] = time.Now()
			h.mu.Unlock()
		}
		if vr.term > maxTerm {
			maxTerm = vr.term
		}
		if vr.granted {
			votes++
			grantedBy = append(grantedBy, vr.peerID)
		}
	}

	if maxTerm > myTerm {
		h.mu.Lock()
		if maxTerm > h.term {
			h.term = maxTerm
			h.votedFor = ""
		}
		h.mu.Unlock()
		return
	}

	if votes >= h.quorum {
		h.promote(myTerm, grantedBy)
	} else {
		// Brief randomized backoff before trying again.
		h.mu.Lock()
		if h.term == myTerm && h.role != HARoleLeader {
			h.suppressUntil = time.Now().Add(h.heartbeat/2 + h.priorityDelay())
		}
		h.mu.Unlock()
	}
}

func (h *haManager) promote(term uint64, grantedBy []string) {
	now := time.Now()
	h.mu.Lock()
	if h.term != term || h.role == HARoleLeader {
		h.mu.Unlock()
		return
	}
	h.role = HARoleLeader
	h.leaderID = h.cfg.ID
	h.leaderLeaseUntil = time.Time{}
	h.suppressUntil = time.Time{}
	clear(h.peerAck)
	for _, id := range grantedBy {
		h.peerAck[id] = now
		h.peerSeen[id] = now
	}
	h.mu.Unlock()

	h.logger.Info("became HA leader", "term", term, "voters", len(grantedBy)+1, "quorum", h.quorum)
	if h.hooks.onRoleChange != nil {
		h.hooks.onRoleChange(true, h.cfg.ID, term)
	}
	h.wake()
}

func (h *haManager) demote(newTerm uint64, newLeader, reason string, suppressFor time.Duration) {
	h.mu.Lock()
	wasLeader := h.role == HARoleLeader
	if newTerm > h.term {
		h.term = newTerm
		h.votedFor = ""
	}
	h.role = HARoleStandby
	h.leaderID = newLeader
	if newLeader == "" {
		h.leaderLeaseUntil = time.Time{}
	}
	if suppressFor > 0 {
		h.suppressUntil = time.Now().Add(suppressFor)
	}
	clear(h.peerAck)
	term := h.term
	h.mu.Unlock()

	if wasLeader {
		h.logger.Warn("stepped down from HA leader", "term", term, "new_leader", newLeader, "reason", reason)
		if h.hooks.onRoleChange != nil {
			h.hooks.onRoleChange(false, newLeader, term)
		}
	}
}

func (h *haManager) hasQuorumLocked(now time.Time) bool {
	if h.quorum == 1 {
		return true
	}
	acks := 1 // self
	for _, p := range h.cfg.Peers {
		if at := h.peerAck[p.ID]; !at.IsZero() && now.Sub(at) < h.lease {
			acks++
		}
	}
	return acks >= h.quorum
}

func (h *haManager) checkLeaderQuorum(now time.Time) {
	if h.quorum == 1 {
		return
	}
	h.mu.RLock()
	if h.role != HARoleLeader {
		h.mu.RUnlock()
		return
	}
	ok := h.hasQuorumLocked(now)
	term := h.term
	h.mu.RUnlock()

	if !ok {
		h.demote(term, "", fmt.Sprintf("lost quorum lease (need %d)", h.quorum), h.heartbeat)
	}
}

func (h *haManager) sendHeartbeats() {
	now := time.Now()
	h.mu.RLock()
	if h.role != HARoleLeader {
		h.mu.RUnlock()
		return
	}
	term := h.term
	var peerHashes map[string]string
	for _, p := range h.cfg.Peers {
		seen := h.peerHashSeen[p.ID]
		if seen.IsZero() || now.Sub(seen) >= h.lease {
			continue
		}
		if ph := h.peerConfigHash[p.ID]; ph != "" {
			if peerHashes == nil {
				peerHashes = make(map[string]string, len(h.cfg.Peers))
			}
			peerHashes[p.ID] = ph
		}
	}
	h.mu.RUnlock()

	var epoch uint64
	if h.hooks.epoch != nil {
		epoch = h.hooks.epoch()
	}
	var drains map[uint8]string
	if h.hooks.manualDrains != nil {
		drains = h.hooks.manualDrains()
	}
	localHash := h.localConfigHash()
	hb := control.HAHeartbeat{
		Term:             term,
		LeaderID:         h.cfg.ID,
		Priority:         h.cfg.Priority,
		Epoch:            epoch,
		ManualDrains:     drains,
		ConfigHash:       localHash,
		PeerConfigHashes: peerHashes,
	}

	rpcTimeout := min(h.heartbeat, 1*time.Second)
	var wg sync.WaitGroup
	for _, peer := range h.cfg.Peers {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(h.ctx, rpcTimeout)
			defer cancel()
			env, err := h.callPeer(ctx, peer, control.MsgHAHeartbeat, hb, true)
			if err != nil {
				return
			}
			resp, err := control.DecodePayload[control.HAHeartbeatResp](env)
			if err != nil {
				return
			}
			respNow := time.Now()
			h.mu.Lock()
			h.peerSeen[peer.ID] = respNow
			curLocalHash := h.localConfigHash()
			driftLog, hasDriftLog := h.recordPeerHashLocked(peer.ID, resp.ConfigHash, curLocalHash, respNow)
			if resp.Term > h.term {
				newTerm := resp.Term
				h.mu.Unlock()
				if hasDriftLog {
					h.emitDriftLogs([]haDriftLog{driftLog})
				}
				h.demote(newTerm, "", "saw higher term in heartbeat resp", h.heartbeat)
				return
			}
			if resp.OK && h.role == HARoleLeader && h.term == term {
				h.peerAck[peer.ID] = respNow
			}
			h.mu.Unlock()
			if hasDriftLog {
				h.emitDriftLogs([]haDriftLog{driftLog})
			}
		})
	}
	wg.Wait()
}

// stepDown voluntarily relinquishes leadership and broadcasts MsgHAStepDown to peers.
func (h *haManager) stepDown(reason string) bool {
	if !h.cfg.Enabled {
		return false
	}
	h.mu.RLock()
	if h.role != HARoleLeader {
		h.mu.RUnlock()
		return false
	}
	term := h.term
	h.mu.RUnlock()

	h.demote(term, "", reason, h.lease/2)

	msg := control.HAStepDown{
		Term:   term,
		FromID: h.cfg.ID,
		Reason: reason,
	}
	var wg sync.WaitGroup
	for _, peer := range h.cfg.Peers {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			_, _ = h.callPeer(ctx, peer, control.MsgHAStepDown, msg, true)
		})
	}
	wg.Wait()
	return true
}

func (h *haManager) handleClusterConn(conn *quic.Conn) {
	if !h.cfg.Enabled {
		_ = conn.CloseWithError(1, "ha disabled")
		return
	}
	state := conn.ConnectionState()
	if len(state.TLS.PeerCertificates) == 0 {
		_ = conn.CloseWithError(1, "missing controller certificate")
		return
	}
	peerCert := state.TLS.PeerCertificates[0]
	if h.hooks.isRevoked != nil && h.hooks.isRevoked(peerCert) {
		h.logger.Warn("rejected revoked HA peer certificate", "serial", pki.FormatSerial(peerCert.SerialNumber))
		_ = conn.CloseWithError(1, "certificate revoked")
		return
	}
	if !pki.IsControllerCert(peerCert) {
		h.logger.Warn("rejected non-controller certificate on HA ALPN")
		_ = conn.CloseWithError(1, "not a controller certificate")
		return
	}

	stopClose := context.AfterFunc(h.ctx, func() {
		_ = conn.CloseWithError(0, "ha shutdown")
	})
	defer stopClose()

	for {
		stream, err := conn.AcceptStream(h.ctx)
		if err != nil {
			return
		}
		h.wg.Go(func() {
			h.handleClusterStream(stream)
		})
	}
}

func (h *haManager) handleClusterStream(stream *quic.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	env, err := control.ReadEnvelope(stream)
	if err != nil {
		return
	}
	switch env.Type {
	case control.MsgHAVoteReq:
		req, err := control.DecodePayload[control.HAVoteReq](env)
		if err != nil {
			return
		}
		resp := h.handleVoteReq(req)
		_ = control.WriteMessage(stream, control.MsgHAVoteResp, resp)

	case control.MsgHAHeartbeat:
		req, err := control.DecodePayload[control.HAHeartbeat](env)
		if err != nil {
			return
		}
		resp := h.handleHeartbeat(req)
		_ = control.WriteMessage(stream, control.MsgHAHeartbeatResp, resp)

	case control.MsgHAStepDown:
		req, err := control.DecodePayload[control.HAStepDown](env)
		if err != nil {
			return
		}
		h.handleStepDown(req)
		_ = control.WriteMessage(stream, control.MsgHAHeartbeatResp, control.HAHeartbeatResp{
			Term:   req.Term,
			FromID: h.cfg.ID,
			OK:     true,
		})
	}
}

func (h *haManager) handleVoteReq(req control.HAVoteReq) control.HAVoteResp {
	now := time.Now()
	h.mu.Lock()
	h.peerSeen[req.CandidateID] = now

	if req.Term < h.term {
		resp := control.HAVoteResp{Term: h.term, VoterID: h.cfg.ID, Granted: false, Reason: "stale term"}
		h.mu.Unlock()
		return resp
	}
	if h.role == HARoleLeader && h.hasQuorumLocked(now) {
		resp := control.HAVoteResp{Term: h.term, VoterID: h.cfg.ID, Granted: false, Reason: "active leader quorum"}
		h.mu.Unlock()
		return resp
	}
	// Leader-lease disruption guard: never grant votes while a known leader lease is active.
	if h.leaderID != "" && h.leaderID != req.CandidateID && now.Before(h.leaderLeaseUntil) {
		resp := control.HAVoteResp{Term: h.term, VoterID: h.cfg.ID, Granted: false, Reason: "active leader lease"}
		h.mu.Unlock()
		return resp
	}
	if req.Term == h.term && h.votedFor != "" && h.votedFor != req.CandidateID {
		resp := control.HAVoteResp{Term: h.term, VoterID: h.cfg.ID, Granted: false, Reason: "already voted"}
		h.mu.Unlock()
		return resp
	}

	wasLeader := h.role == HARoleLeader
	h.term = req.Term
	h.votedFor = req.CandidateID
	h.role = HARoleStandby
	h.leaderID = ""
	h.leaderLeaseUntil = now.Add(h.lease)
	clear(h.peerAck)
	resp := control.HAVoteResp{Term: h.term, VoterID: h.cfg.ID, Granted: true}
	h.mu.Unlock()

	if wasLeader && h.hooks.onRoleChange != nil {
		h.hooks.onRoleChange(false, "", req.Term)
	}
	return resp
}

func (h *haManager) handleHeartbeat(req control.HAHeartbeat) control.HAHeartbeatResp {
	now := time.Now()
	localHash := h.localConfigHash()
	var driftLogs []haDriftLog

	h.mu.Lock()
	h.peerSeen[req.LeaderID] = now

	if req.Term < h.term {
		resp := control.HAHeartbeatResp{Term: h.term, FromID: h.cfg.ID, OK: false, ConfigHash: localHash}
		h.mu.Unlock()
		return resp
	}

	if ev, ok := h.recordPeerHashLocked(req.LeaderID, req.ConfigHash, localHash, now); ok {
		driftLogs = append(driftLogs, ev)
	}
	for peerID, peerHash := range req.PeerConfigHashes {
		if peerID == req.LeaderID {
			continue
		}
		if ev, ok := h.recordPeerHashLocked(peerID, peerHash, localHash, now); ok {
			driftLogs = append(driftLogs, ev)
		}
	}

	wasLeader := h.role == HARoleLeader
	h.term = req.Term
	h.leaderID = req.LeaderID
	h.votedFor = req.LeaderID
	h.role = HARoleStandby
	h.leaderLeaseUntil = now.Add(h.lease)
	if wasLeader {
		clear(h.peerAck)
	}
	resp := control.HAHeartbeatResp{Term: h.term, FromID: h.cfg.ID, OK: true, ConfigHash: localHash}
	h.mu.Unlock()

	h.emitDriftLogs(driftLogs)
	if wasLeader && h.hooks.onRoleChange != nil {
		h.hooks.onRoleChange(false, req.LeaderID, req.Term)
	}
	if h.hooks.onHeartbeat != nil {
		h.hooks.onHeartbeat(req.Epoch, req.ManualDrains)
	}
	return resp
}

func (h *haManager) handleStepDown(req control.HAStepDown) {
	now := time.Now()
	h.mu.Lock()
	h.peerSeen[req.FromID] = now
	if req.Term >= h.term && (h.leaderID == "" || h.leaderID == req.FromID) {
		h.leaderID = ""
		h.leaderLeaseUntil = time.Time{}
		h.suppressUntil = time.Time{}
		if req.Term > h.term {
			h.term = req.Term
			h.votedFor = ""
		}
		h.mu.Unlock()
		h.logger.Info("received leader stepdown", "from", req.FromID, "term", req.Term, "reason", req.Reason)
		h.wake()
		return
	}
	h.mu.Unlock()
}

func (h *haManager) callPeer(ctx context.Context, peer HAPeerConfig, msgType string, payload any, expectResp bool) (control.Envelope, error) {
	conn, err := h.getOrDialPeer(ctx, peer)
	if err != nil {
		return control.Envelope{}, err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		h.evictPeerConn(peer.ID, conn)
		conn, err = h.getOrDialPeer(ctx, peer)
		if err != nil {
			return control.Envelope{}, err
		}
		stream, err = conn.OpenStreamSync(ctx)
		if err != nil {
			h.evictPeerConn(peer.ID, conn)
			return control.Envelope{}, err
		}
	}
	defer stream.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(dl)
	}
	if err := control.WriteMessage(stream, msgType, payload); err != nil {
		h.evictPeerConn(peer.ID, conn)
		return control.Envelope{}, err
	}
	if !expectResp {
		return control.Envelope{}, nil
	}
	env, err := control.ReadEnvelope(stream)
	if err != nil {
		h.evictPeerConn(peer.ID, conn)
		return control.Envelope{}, err
	}
	return env, nil
}

func (h *haManager) getOrDialPeer(ctx context.Context, peer HAPeerConfig) (*quic.Conn, error) {
	h.connMu.Lock()
	if conn := h.peerConns[peer.ID]; conn != nil && conn.Context().Err() == nil {
		h.connMu.Unlock()
		return conn, nil
	}
	h.connMu.Unlock()

	if h.hooks.getTLS == nil {
		return nil, errors.New("controller: ha TLS callback missing")
	}
	caPEM, certPEM, keyPEM := h.hooks.getTLS()
	tlsCfg, err := pki.LoadClientTLSConfig(caPEM, certPEM, keyPEM, pki.ControllerDNSName, pki.ClusterALPN)
	if err != nil {
		return nil, err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", peer.Addr)
	if err != nil {
		return nil, err
	}
	bindNet := "udp4"
	bindIP := net.IPv4zero
	if udpAddr.IP != nil && udpAddr.IP.To4() == nil {
		bindNet = "udp6"
		bindIP = net.IPv6zero
	}
	udpConn, err := net.ListenUDP(bindNet, &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: udpConn}
	conn, err := tr.Dial(ctx, udpAddr, tlsCfg, &quic.Config{
		KeepAlivePeriod: h.heartbeat,
		MaxIdleTimeout:  max(h.lease, 5*time.Second),
	})
	if err != nil {
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, err
	}

	h.connMu.Lock()
	oldConn := h.peerConns[peer.ID]
	oldTr := h.peerTrs[peer.ID]
	oldUDP := h.peerUDPs[peer.ID]
	h.peerConns[peer.ID] = conn
	h.peerTrs[peer.ID] = tr
	h.peerUDPs[peer.ID] = udpConn
	h.connMu.Unlock()

	if oldConn != nil {
		_ = oldConn.CloseWithError(0, "replaced")
	}
	if oldTr != nil {
		_ = oldTr.Close()
	}
	if oldUDP != nil {
		_ = oldUDP.Close()
	}
	return conn, nil
}

func (h *haManager) evictPeerConn(peerID string, conn *quic.Conn) {
	h.connMu.Lock()
	cur := h.peerConns[peerID]
	if cur != conn {
		h.connMu.Unlock()
		return
	}
	oldTr := h.peerTrs[peerID]
	oldUDP := h.peerUDPs[peerID]
	delete(h.peerConns, peerID)
	delete(h.peerTrs, peerID)
	delete(h.peerUDPs, peerID)
	h.connMu.Unlock()

	_ = conn.CloseWithError(0, "evicted")
	if oldTr != nil {
		_ = oldTr.Close()
	}
	if oldUDP != nil {
		_ = oldUDP.Close()
	}
}
