package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/fib"
	"github.com/soasurs/quiver/internal/forward"
	"github.com/soasurs/quiver/internal/pki"
	"github.com/soasurs/quiver/internal/transport"
	"github.com/soasurs/quiver/internal/tun"
	"github.com/soasurs/quiver/internal/version"
	"github.com/soasurs/quiver/internal/wire"
)

// Options wires runtime credentials and optional injected TUN device for Agent.
type Options struct {
	Config  Config
	CAPEM   []byte
	CertPEM []byte
	KeyPEM  []byte
	TUN     tun.Device // Optional override (used by tests); if nil and Config.TUN.Enabled, opens OS TUN.
	Logger  *slog.Logger
}

type drainRequest struct {
	drain  bool
	reason string
	done   chan error
}

type agentCtrlSession struct {
	groupIdx   int
	addr       string
	linkNotify chan struct{}
	drainCh    chan drainRequest
	isLeader   atomic.Bool
	leaderID   atomic.Pointer[string]
}

// Agent runs either as an Edge node (with TUN + source-routing FIB) or a Relay node (zero-TUN).
type Agent struct {
	reloadMu     sync.Mutex
	cfgMu        sync.RWMutex
	cfg          Config
	opts         Options
	logger       *slog.Logger
	fib          *fib.Store
	pool         *transport.PeerPool
	ctrlRelays   []*transport.UDPRelay
	fwd          *forward.Manager
	tunDev       tun.Device
	ownsTUN      bool
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	ctrlMu       sync.RWMutex
	ctrlSessions map[int]*agentCtrlSession
	rxLocalBufs  [transport.MaxBatchSize][]byte
	rxLocalSizes [transport.MaxBatchSize]int
}

// New constructs an Agent and prepares its QUIC peer pool and optional TUN device.
func New(opts Options) (*Agent, error) {
	cfg := opts.Config
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	fibStore := fib.NewStore(cfg.FIBCachePath)
	if cfg.FIBCachePath != "" {
		if err := fibStore.LoadCache(cfg.FIBCachePath); err == nil {
			logger.Info("loaded FIB cache", "path", cfg.FIBCachePath, "epoch", fibStore.Epoch())
		}
	}
	if len(cfg.StaticRoutes) > 0 {
		if _, err := fibStore.Replace(0, cfg.StaticRoutes); err != nil {
			return nil, fmt.Errorf("agent: static routes: %w", err)
		}
	}

	var dev tun.Device
	ownsTUN := false
	if opts.TUN != nil {
		dev = opts.TUN
	} else if cfg.TUN.Enabled {
		opened, err := tun.Open(cfg.TUN.Name, cfg.TUN.MTU)
		if err != nil {
			return nil, fmt.Errorf("agent: open TUN: %w", err)
		}
		if err := tun.ConfigureInterface(opened.Name(), opened.MTU(), cfg.TUN.Addresses, cfg.TUN.Routes, cfg.TUN.RouteTable); err != nil {
			_ = opened.Close()
			return nil, fmt.Errorf("agent: configure TUN: %w", err)
		}
		dev = opened
		ownsTUN = true
		vnet := false
		if vr, ok := opened.(interface{ VNetHdr() bool }); ok {
			vnet = vr.VNetHdr()
		}
		logger.Info("TUN interface ready", "name", opened.Name(), "mtu", opened.MTU(), "vnet_hdr", vnet)
	}

	ctx, cancel := context.WithCancel(context.Background())
	a := &Agent{
		cfg:          cfg,
		opts:         opts,
		logger:       logger,
		fib:          fibStore,
		tunDev:       dev,
		ownsTUN:      ownsTUN,
		ctx:          ctx,
		cancel:       cancel,
		ctrlSessions: make(map[int]*agentCtrlSession),
	}

	pool, err := transport.NewPeerPool(transport.Config{
		NodeID:         cfg.NodeID,
		ListenAddr:     cfg.ListenAddr,
		FWMark:         cfg.FWMark,
		CAPEM:          opts.CAPEM,
		CertPEM:        opts.CertPEM,
		KeyPEM:         opts.KeyPEM,
		RevokedSerials: cfg.RevokedSerials,
		ProbeInterval:  cfg.probeInterval(),
		Logger:         logger.With("component", "pool"),
		OnDataBatch:    a.handleIncomingBatch,
		OnLinkChange: func(peerID uint8, up bool) {
			logger.Info("link state changed", "peer", peerID, "up", up)
			a.fanOutLinkNotify()
		},
	})
	if err != nil {
		if ownsTUN && dev != nil {
			_ = dev.Close()
		}
		cancel()
		return nil, err
	}
	a.pool = pool

	for i, rc := range cfg.controlRelays() {
		var idle time.Duration
		if rc.IdleTimeoutSec > 0 {
			idle = time.Duration(rc.IdleTimeoutSec) * time.Second
		}
		relay, err := transport.NewUDPRelay(transport.UDPRelayConfig{
			ListenAddr:  rc.ListenAddr,
			TargetAddr:  rc.TargetAddr,
			FWMark:      cfg.FWMark,
			ControlQoS:  true,
			IdleTimeout: idle,
			MaxSessions: rc.MaxSessions,
			Logger:      logger.With("component", "ctrl_relay", "idx", i),
		})
		if err != nil {
			for _, prev := range a.ctrlRelays {
				_ = prev.Close()
			}
			_ = pool.Close()
			if ownsTUN && dev != nil {
				_ = dev.Close()
			}
			cancel()
			return nil, fmt.Errorf("agent: control relay[%d]: %w", i, err)
		}
		a.ctrlRelays = append(a.ctrlRelays, relay)
	}

	// Always initialize forward.Manager (even when empty) so hot reload can add rules dynamically.
	// Pass fwmark=0 so forwarded connections route normally into the overlay TUN (qv0).
	fwdMgr, err := forward.NewManager(cfg.PortForwards, 0, logger.With("component", "forward"))
	if err != nil {
		for _, prev := range a.ctrlRelays {
			_ = prev.Close()
		}
		_ = pool.Close()
		if ownsTUN && dev != nil {
			_ = dev.Close()
		}
		cancel()
		return nil, fmt.Errorf("agent: port forwards: %w", err)
	}
	a.fwd = fwdMgr

	if len(cfg.StaticPeers) > 0 {
		a.pool.SyncPeers(cfg.StaticPeers)
	}
	return a, nil
}

// LocalControlRelayAddr returns the first bound transparent UDP control relay address, or nil if disabled.
func (a *Agent) LocalControlRelayAddr() net.Addr {
	if len(a.ctrlRelays) == 0 {
		return nil
	}
	return a.ctrlRelays[0].LocalAddr()
}

// LocalControlRelayAddrs returns all bound transparent UDP control relay addresses.
func (a *Agent) LocalControlRelayAddrs() []net.Addr {
	if len(a.ctrlRelays) == 0 {
		return nil
	}
	out := make([]net.Addr, 0, len(a.ctrlRelays))
	for _, r := range a.ctrlRelays {
		out = append(out, r.LocalAddr())
	}
	return out
}

// LocalDataAddr returns the agent's bound data-plane UDP address.
func (a *Agent) LocalDataAddr() net.Addr {
	return a.pool.LocalAddr()
}

// ForwardTCPAddrs returns the currently bound TCP port-forwarding listener addresses.
func (a *Agent) ForwardTCPAddrs() []net.Addr {
	if a.fwd == nil {
		return nil
	}
	return a.fwd.TCPAddrs()
}

// ForwardUDPAddrs returns the currently bound UDP port-forwarding relay addresses.
func (a *Agent) ForwardUDPAddrs() []net.Addr {
	if a.fwd == nil {
		return nil
	}
	return a.fwd.UDPAddrs()
}

// FIB returns the agent's local forwarding store for inspection.
func (a *Agent) FIB() *fib.Store {
	return a.fib
}

// Start launches the peer pool, optional control relays, TUN reader (if edge), and controller clients.
func (a *Agent) Start() {
	a.pool.Start()
	for _, r := range a.ctrlRelays {
		r.Start()
	}
	if a.fwd != nil {
		a.fwd.Start()
	}
	if a.tunDev != nil {
		a.wg.Go(a.tunReadLoop)
	}
	groups := a.snapshotControllerGroups()
	for i := range groups {
		idx := i
		a.wg.Go(func() {
			a.controlLoopForGroup(idx)
		})
	}
}

// Reload validates and hot-swaps reloadable agent config, port forwards, identity PEMs,
// and CRL without exiting or interrupting active forwarding sessions.
func (a *Agent) Reload(cfg Config, caPEM, certPEM, keyPEM []byte) error {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	if len(caPEM) == 0 || len(certPEM) == 0 || len(keyPEM) == 0 {
		return errors.New("agent: reload requires CA, cert, and key PEMs")
	}
	// Pre-validate identity and CRL before mutating port forwarders for full atomicity.
	if _, _, _, err := pki.LoadIdentity(caPEM, certPEM, keyPEM); err != nil {
		return fmt.Errorf("agent: reload identity: %w", err)
	}
	if _, err := pki.ParseSerialSet(cfg.RevokedSerials); err != nil {
		return fmt.Errorf("agent: reload revoked serials: %w", err)
	}
	if a.fwd != nil {
		if err := a.fwd.Reload(cfg.PortForwards); err != nil {
			return fmt.Errorf("agent: reload port forwards: %w", err)
		}
	}
	if err := a.pool.UpdateIdentity(caPEM, certPEM, keyPEM); err != nil {
		return err
	}
	if err := a.pool.SetRevokedSerials(cfg.RevokedSerials); err != nil {
		return fmt.Errorf("agent: reload revoked serials: %w", err)
	}

	a.cfgMu.Lock()
	a.cfg.RevokedSerials = cfg.RevokedSerials
	a.cfg.ShutdownDrainMs = cfg.ShutdownDrainMs
	a.cfg.ControllerAddr = cfg.ControllerAddr
	a.cfg.ControllerAddrs = cfg.ControllerAddrs
	a.cfg.ControllerDNS = cfg.ControllerDNS
	a.cfg.Controllers = cfg.Controllers
	a.cfg.ReportIntervalSec = cfg.ReportIntervalSec
	a.cfg.PortForwards = slices.Clone(cfg.PortForwards)
	a.opts.CAPEM = caPEM
	a.opts.CertPEM = certPEM
	a.opts.KeyPEM = keyPEM
	a.cfgMu.Unlock()

	a.logger.Info("agent config and identity reloaded",
		"revoked_serials", len(cfg.RevokedSerials),
		"port_forwards", len(cfg.PortForwards),
	)
	return nil
}

func (a *Agent) snapshotControlTLS(groupDNS string) (caPEM, certPEM, keyPEM []byte, serverName string, reportInterval time.Duration) {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	sn := cmp.Or(groupDNS, a.cfg.ControllerDNS, pki.ControllerDNSName)
	return a.opts.CAPEM, a.opts.CertPEM, a.opts.KeyPEM, sn, a.cfg.reportInterval()
}

func (a *Agent) snapshotControllerGroups() []ControllerGroup {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	src := a.cfg.controllerGroups()
	out := make([]ControllerGroup, len(src))
	for i, g := range src {
		out[i] = ControllerGroup{
			Name:  g.Name,
			Addrs: append([]string(nil), g.Addrs...),
			DNS:   g.DNS,
		}
	}
	return out
}

func (a *Agent) fanOutLinkNotify() {
	a.ctrlMu.RLock()
	for _, sess := range a.ctrlSessions {
		select {
		case sess.linkNotify <- struct{}{}:
		default:
		}
	}
	a.ctrlMu.RUnlock()
}

func (a *Agent) snapshotShutdownDrainTimeout() time.Duration {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	return a.cfg.shutdownDrainTimeout()
}

// GracefulShutdown notifies all connected controllers to auto-drain this node and waits for
// traffic to shift off it before closing data-plane sockets.
// Passing grace <= 0 uses Config.shutdownDrainTimeout().
func (a *Agent) GracefulShutdown(grace time.Duration) error {
	if grace <= 0 {
		grace = a.snapshotShutdownDrainTimeout()
	}
	a.ctrlMu.RLock()
	sessions := make([]*agentCtrlSession, 0, len(a.ctrlSessions))
	for _, sess := range a.ctrlSessions {
		sessions = append(sessions, sess)
	}
	a.ctrlMu.RUnlock()

	if len(sessions) > 0 && grace > 0 {
		var doneChs []chan error
		enqDeadline := time.Now().Add(200 * time.Millisecond)
		for _, sess := range sessions {
			done := make(chan error, 1)
			req := drainRequest{
				drain:  true,
				reason: "graceful shutdown",
				done:   done,
			}
			rem := max(time.Until(enqDeadline), 10*time.Millisecond)
			t := time.NewTimer(rem)
			select {
			case sess.drainCh <- req:
				doneChs = append(doneChs, done)
			case <-t.C:
			case <-a.ctx.Done():
			}
			t.Stop()
		}

		anySent := false
		if len(doneChs) > 0 {
			waitTimer := time.NewTimer(min(grace, 500*time.Millisecond))
			for _, ch := range doneChs {
				select {
				case err := <-ch:
					if err == nil {
						anySent = true
					}
				case <-waitTimer.C:
				case <-a.ctx.Done():
				}
			}
			waitTimer.Stop()
		}

		if anySent {
			a.logger.Info("graceful shutdown drain sent, waiting for traffic shift", "grace", grace, "controllers", len(doneChs))
			t := time.NewTimer(grace)
			select {
			case <-t.C:
			case <-a.ctx.Done():
				t.Stop()
			}
		}
	}
	return a.Close()
}

// Close shuts down the agent, port forwarders, control relays, peer pool, and TUN device.
func (a *Agent) Close() error {
	a.cancel()
	if a.fwd != nil {
		_ = a.fwd.Close()
	}
	for _, r := range a.ctrlRelays {
		_ = r.Close()
	}
	if a.tunDev != nil {
		_ = a.tunDev.Close()
	}
	_ = a.pool.Close()
	a.wg.Wait()
	return nil
}

func (a *Agent) handleIncomingBatch(bufs [][]byte, plainLens []int, _ []uint8, fwdOut *[]transport.TxItem) {
	const frameOff = transport.DataHeadroom - wire.HeaderSize
	localN := 0

	for i := range bufs {
		plen := plainLens[i]
		frame := bufs[i][frameOff : frameOff+plen]
		nextHop, isFinal, err := wire.AdvanceHop(frame)
		if err != nil {
			a.logger.Debug("drop malformed frame", "err", err)
			continue
		}
		if isFinal {
			if nextHop != a.cfg.NodeID {
				a.logger.Debug("drop frame for wrong final node", "dst", nextHop, "local", a.cfg.NodeID)
				continue
			}
			if a.tunDev == nil {
				a.logger.Debug("relay received frame addressed to itself")
				continue
			}
			a.rxLocalBufs[localN] = bufs[i]
			a.rxLocalSizes[localN] = plen - wire.HeaderSize
			localN++
			continue
		}
		*fwdOut = append(*fwdOut, transport.TxItem{
			PeerID:   nextHop,
			Buf:      bufs[i],
			PlainLen: plen,
		})
	}

	if localN > 0 {
		if bd, ok := a.tunDev.(tun.BatchDevice); ok {
			_ = bd.WriteBatch(a.rxLocalBufs[:localN], a.rxLocalSizes[:localN], transport.DataHeadroom)
		} else {
			for i := range localN {
				_, _ = a.tunDev.Write(a.rxLocalBufs[i][transport.DataHeadroom : transport.DataHeadroom+a.rxLocalSizes[i]])
			}
		}
		clear(a.rxLocalBufs[:localN])
	}
}

func (a *Agent) tunReadLoop() {
	if bd, ok := a.tunDev.(tun.BatchDevice); ok {
		a.tunReadBatchLoop(bd)
		return
	}

	mtu := a.tunDev.MTU()
	if mtu <= 0 {
		mtu = 1300
	}
	readBuf := make([]byte, max(mtu, 1500)+64)
	sendBuf := make([]byte, max(mtu, 1500)+64+wire.HeaderSize)

	for {
		n, err := a.tunDev.Read(readBuf)
		if err != nil {
			if a.ctx.Err() != nil {
				return
			}
			a.logger.Warn("TUN read error", "err", err)
			return
		}
		pkt := readBuf[:n]
		dst, ok := extractDstIP(pkt)
		if !ok {
			continue
		}
		path, _, found := a.fib.Lookup(dst, a.pool.IsPeerUp)
		if !found || len(path) == 0 {
			continue
		}
		fn, err := wire.EncodeDataFrame(sendBuf, path, 0, pkt)
		if err != nil {
			continue
		}
		if err := a.pool.SendData(path[0], sendBuf[:fn]); err != nil {
			if dtl, ok := errors.AsType[*transport.DatagramTooLargeError](err); ok {
				minMTU := 576
				if dst.Is6() {
					minMTU = 1280
				}
				effMTU := uint16(max(int(dtl.MaxDatagramPayloadSize)-wire.HeaderSize, minMTU))
				if ptb, ok := tun.BuildPacketTooBig(pkt, effMTU); ok {
					_, _ = a.tunDev.Write(ptb)
				}
			}
		}
	}
}

func (a *Agent) tunReadBatchLoop(bd tun.BatchDevice) {
	const frameOff = transport.DataHeadroom - wire.HeaderSize
	batchSz := min(max(bd.BatchSize(), 1), transport.MaxBatchSize)
	bufs := make([][]byte, batchSz)
	for i := range bufs {
		bufs[i] = make([]byte, transport.PacketBufSize)
	}
	sizes := make([]int, batchSz)
	txItems := make([]transport.TxItem, 0, batchSz)
	sender := a.pool.NewBatchSender()

	for {
		n, err := bd.ReadBatch(bufs, sizes, transport.DataHeadroom)
		if err != nil {
			if a.ctx.Err() != nil {
				return
			}
			a.logger.Warn("TUN read batch error", "err", err)
			return
		}

		txItems = txItems[:0]
		var lastDst netip.Addr
		var lastPath []uint8

		for i := range n {
			sz := sizes[i]
			pkt := bufs[i][transport.DataHeadroom : transport.DataHeadroom+sz]
			dst, ok := extractDstIP(pkt)
			if !ok {
				continue
			}
			var path []uint8
			if dst == lastDst && len(lastPath) > 0 {
				path = lastPath
			} else {
				var found bool
				path, _, found = a.fib.Lookup(dst, a.pool.IsPeerUp)
				if !found || len(path) == 0 {
					continue
				}
				lastDst = dst
				lastPath = path
			}

			plainLen := wire.HeaderSize + sz
			if plainLen > transport.MaxPlaintextSize {
				minMTU := 576
				if dst.Is6() {
					minMTU = 1280
				}
				effMTU := uint16(max(transport.MaxPlaintextSize-wire.HeaderSize, minMTU))
				if ptb, ok := tun.BuildPacketTooBig(pkt, effMTU); ok {
					_, _ = a.tunDev.Write(ptb)
				}
				continue
			}

			var hdr wire.Header
			hdr.Version = wire.Version
			hdr.Type = wire.FrameData
			hdr.TTL = wire.DefaultTTL
			hdr.HopIdx = 0
			hdr.HopCnt = uint8(len(path))
			copy(hdr.Path[:], path)
			if err := wire.EncodeHeader(bufs[i][frameOff:transport.DataHeadroom], hdr); err != nil {
				continue
			}
			txItems = append(txItems, transport.TxItem{
				PeerID:   path[0],
				Buf:      bufs[i],
				PlainLen: plainLen,
			})
		}

		if len(txItems) > 0 {
			_ = sender.Send(txItems)
		}
	}
}

func extractDstIP(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 20 {
		return netip.Addr{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		return netip.AddrFrom4([4]byte(pkt[16:20])), true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom16([16]byte(pkt[24:40])), true
	default:
		return netip.Addr{}, false
	}
}

func (a *Agent) controlLoopForGroup(groupIdx int) {
	backoff := 250 * time.Millisecond
	const maxBackoff = 10 * time.Second
	idx := 0
	failsInCycle := 0

	for {
		if a.ctx.Err() != nil {
			return
		}
		groups := a.snapshotControllerGroups()
		if groupIdx >= len(groups) || len(groups[groupIdx].Addrs) == 0 {
			return
		}
		grp := groups[groupIdx]
		if idx >= len(grp.Addrs) {
			idx = 0
		}
		addr := grp.Addrs[idx]
		startedAt := time.Now()
		err := a.runControlSession(groupIdx, grp.Name, grp.DNS, addr)
		if a.ctx.Err() != nil {
			return
		}
		if time.Since(startedAt) > 5*time.Second {
			backoff = 250 * time.Millisecond
			failsInCycle = 0
		}
		groups = a.snapshotControllerGroups()
		if groupIdx >= len(groups) || len(groups[groupIdx].Addrs) == 0 {
			return
		}
		addrs := groups[groupIdx].Addrs
		idx = (idx + 1) % len(addrs)
		failsInCycle++

		wait := 100 * time.Millisecond
		if failsInCycle >= len(addrs) {
			wait = backoff
			backoff = min(backoff*2, maxBackoff)
			failsInCycle = 0
		}
		a.logger.Warn("controller session lost, entering Fail-Static and retrying",
			"group", cmp.Or(grp.Name, fmt.Sprintf("%d", groupIdx)),
			"addr", addr,
			"next_addr", addrs[idx],
			"err", err,
			"retry_in", wait,
		)
		t := time.NewTimer(wait)
		select {
		case <-a.ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

func (a *Agent) runControlSession(groupIdx int, groupName, groupDNS, ctrlAddr string) error {
	caPEM, certPEM, keyPEM, serverName, reportInterval := a.snapshotControlTLS(groupDNS)
	tlsCfg, err := pki.LoadClientTLSConfig(caPEM, certPEM, keyPEM, serverName, pki.ControlALPN)
	if err != nil {
		return err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", ctrlAddr)
	if err != nil {
		return err
	}
	bindAddr := "0.0.0.0:0"
	if udpAddr.IP != nil && udpAddr.IP.To4() == nil {
		bindAddr = "[::]:0"
	}
	udpConn, err := transport.ListenUDP(bindAddr, a.cfg.FWMark)
	if err != nil {
		return err
	}
	defer udpConn.Close()
	transport.SetControlQoS(udpConn)
	tr := &quic.Transport{Conn: udpConn}
	defer tr.Close()

	dialCtx, dialCancel := context.WithTimeout(a.ctx, 5*time.Second)
	conn, err := tr.Dial(dialCtx, udpAddr, tlsCfg, &quic.Config{
		KeepAlivePeriod: 10 * time.Second,
		MaxIdleTimeout:  30 * time.Second,
	})
	dialCancel()
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "agent closing")
	stopConn := context.AfterFunc(a.ctx, func() {
		_ = conn.CloseWithError(0, "agent closing")
	})
	defer stopConn()

	stream, err := conn.OpenStreamSync(a.ctx)
	if err != nil {
		return err
	}
	defer stream.Close()

	ep := a.cfg.PublicEndpoint
	if ep == "" {
		// In tests or ephemeral binds, leave empty so NAT/private tie-breaker applies.
	}
	if err := control.WriteMessage(stream, control.MsgRegister, control.RegisterReq{
		NodeID:   a.cfg.NodeID,
		Name:     a.cfg.Name,
		Role:     a.cfg.Role,
		Endpoint: ep,
		Prefixes: a.cfg.Prefixes,
		Version:  version.Version,
	}); err != nil {
		return err
	}

	env, err := control.ReadEnvelope(stream)
	if err != nil {
		return err
	}
	if env.Type != control.MsgRegisterResp {
		return fmt.Errorf("unexpected response %q", env.Type)
	}
	resp, err := control.DecodePayload[control.RegisterResp](env)
	if err != nil {
		return err
	}
	if !resp.Accepted {
		return fmt.Errorf("registration rejected: %s", resp.Reason)
	}
	if len(resp.RevokedSerials) > 0 {
		if err := a.pool.SetRevokedSerials(resp.RevokedSerials); err != nil {
			a.logger.Warn("invalid revoked_serials in register_resp", "err", err)
		}
	}
	isLeader := resp.IsLeader || (resp.HARole == "" && resp.LeaderID == "")
	if isLeader {
		a.pool.SyncPeers(resp.Peers)
	}
	role := "standby"
	if isLeader {
		role = "leader"
	}
	a.logger.Info("registered with controller",
		"group", cmp.Or(groupName, fmt.Sprintf("%d", groupIdx)),
		"addr", ctrlAddr,
		"role", role,
		"leader_id", resp.LeaderID,
		"peers", len(resp.Peers),
		"epoch", resp.Epoch,
	)

	sess := &agentCtrlSession{
		groupIdx:   groupIdx,
		addr:       ctrlAddr,
		linkNotify: make(chan struct{}, 1),
		drainCh:    make(chan drainRequest, 1),
	}
	sess.isLeader.Store(isLeader)
	lid := resp.LeaderID
	sess.leaderID.Store(&lid)

	a.ctrlMu.Lock()
	a.ctrlSessions[groupIdx] = sess
	a.ctrlMu.Unlock()
	defer func() {
		a.ctrlMu.Lock()
		if a.ctrlSessions[groupIdx] == sess {
			delete(a.ctrlSessions, groupIdx)
		}
		a.ctrlMu.Unlock()
	}()

	sCtx, sCancel := context.WithCancel(a.ctx)
	defer sCancel()

	// Cancel blocking stream reads immediately when sCtx is canceled (shutdown or writer exit).
	stopClose := context.AfterFunc(sCtx, func() {
		_ = stream.Close()
		_ = conn.CloseWithError(0, "agent closing")
	})
	defer stopClose()

	ackCh := make(chan uint64, 8)
	errCh := make(chan error, 1)
	var sessWG sync.WaitGroup

	// Writer goroutine (owns all writes on control stream).
	sessWG.Go(func() {
		sendReport := func() error {
			return control.WriteMessage(stream, control.MsgLinkReport, control.LinkReport{
				NodeID:    a.cfg.NodeID,
				Timestamp: time.Now().Unix(),
				Links:     a.pool.SnapshotMetrics(),
			})
		}
		if err := sendReport(); err != nil {
			sCancel()
			return
		}
		ticker := time.NewTicker(reportInterval)
		defer ticker.Stop()

		for {
			select {
			case <-sCtx.Done():
				return
			case req := <-sess.drainCh:
				err := control.WriteMessage(stream, control.MsgNodeDrain, control.NodeDrain{
					NodeID: a.cfg.NodeID,
					Drain:  req.drain,
					Reason: req.reason,
				})
				req.done <- err
				if err != nil {
					sCancel()
					return
				}
			case ep := <-ackCh:
				if err := control.WriteMessage(stream, control.MsgFibAck, control.FibAck{NodeID: a.cfg.NodeID, Epoch: ep}); err != nil {
					sCancel()
					return
				}
			case <-sess.linkNotify:
				if err := sendReport(); err != nil {
					sCancel()
					return
				}
			case <-ticker.C:
				if err := sendReport(); err != nil {
					sCancel()
					return
				}
			}
		}
	})

	// Reader goroutine.
	sessWG.Go(func() {
		for {
			env, err := control.ReadEnvelope(stream)
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
				sCancel()
				return
			}
			switch env.Type {
			case control.MsgPeerSync:
				ps, err := control.DecodePayload[control.PeerSync](env)
				if err == nil {
					sess.isLeader.Store(true)
					if ps.RevokedSerials != nil {
						if err := a.pool.SetRevokedSerials(ps.RevokedSerials); err != nil {
							a.logger.Warn("invalid revoked_serials in peer_sync", "err", err)
						}
					}
					a.pool.SyncPeers(ps.Peers)
				}
			case control.MsgFibPush:
				fp, err := control.DecodePayload[control.FibPush](env)
				if err != nil {
					continue
				}
				sess.isLeader.Store(true)
				applied, err := a.fib.Replace(fp.Epoch, fp.Entries)
				if err != nil {
					a.logger.Warn("FIB apply error", "epoch", fp.Epoch, "err", err)
					continue
				}
				if applied {
					a.logger.Info("FIB updated", "epoch", fp.Epoch, "routes", len(fp.Entries))
					select {
					case ackCh <- fp.Epoch:
					default:
					}
				}
			}
		}
	})

	sessWG.Wait()
	select {
	case err := <-errCh:
		return err
	default:
		return a.ctx.Err()
	}
}
