package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/pki"
	"github.com/soasurs/quiver/internal/wire"
)

func TestReplayWindow(t *testing.T) {
	var w replayWindow

	// seq == 0 is always rejected.
	if w.check(0) || w.accept(0) {
		t.Fatal("seq 0 must be rejected")
	}

	// In-order accept and duplicate reject.
	for seq := uint64(1); seq <= 10; seq++ {
		if !w.check(seq) || !w.accept(seq) {
			t.Fatalf("expected seq %d accepted", seq)
		}
		if w.check(seq) || w.accept(seq) {
			t.Fatalf("expected duplicate seq %d rejected", seq)
		}
	}

	// Jump forward leaving gaps inside the 2048 window.
	if !w.accept(100) {
		t.Fatal("expected seq 100 accepted")
	}
	if !w.check(50) || !w.accept(50) {
		t.Fatal("expected out-of-order seq 50 accepted")
	}
	if w.check(50) || w.accept(50) {
		t.Fatal("expected duplicate out-of-order seq 50 rejected")
	}

	// Jump forward > 2048 resets window cleanly.
	if !w.accept(5100) {
		t.Fatal("expected seq 5100 accepted")
	}
	// Stale seq older than window (>= 2048 behind) must be rejected.
	if w.check(3052) || w.accept(3052) {
		t.Fatal("expected stale seq 3052 rejected")
	}
	if !w.check(3053) || !w.accept(3053) {
		t.Fatal("expected edge-of-window seq 3053 accepted")
	}
}

func TestPQHandshakeAndSeamlessRekey(t *testing.T) {
	caCert, caKey, err := pki.GenerateCA("PQ Rekey Test", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	c1, k1, err := pki.IssueNodeCert(caCert, caKey, 1, "n1", 0)
	if err != nil {
		t.Fatalf("IssueNodeCert 1: %v", err)
	}
	c2, k2, err := pki.IssueNodeCert(caCert, caKey, 2, "n2", 0)
	if err != nil {
		t.Fatalf("IssueNodeCert 2: %v", err)
	}

	var recvCount atomic.Int64
	p1, err := NewPeerPool(Config{
		NodeID:        1,
		ListenAddr:    "127.0.0.1:0",
		CAPEM:         caCert,
		CertPEM:       c1,
		KeyPEM:        k1,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  150 * time.Millisecond,
		RekeyInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPeerPool p1: %v", err)
	}
	defer p1.Close()

	p2, err := NewPeerPool(Config{
		NodeID:        2,
		ListenAddr:    "127.0.0.1:0",
		CAPEM:         caCert,
		CertPEM:       c2,
		KeyPEM:        k2,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  150 * time.Millisecond,
		RekeyInterval: 200 * time.Millisecond,
		OnData: func(from uint8, frame []byte) {
			if from == 1 {
				recvCount.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewPeerPool p2: %v", err)
	}
	defer p2.Close()

	p1.Start()
	p2.Start()
	p2.SyncPeers([]control.PeerInfo{{NodeID: 1, Role: control.RoleOversea, Dial: false}})
	p1.SyncPeers([]control.PeerInfo{{NodeID: 2, Role: control.RoleOversea, Endpoint: p2.LocalAddr().String(), Dial: true}})

	// Wait for initial session.
	deadline := time.Now().Add(4 * time.Second)
	var firstSID uint32
	for time.Now().Before(deadline) {
		firstSID = p1.ActiveRXSessionID(2)
		if firstSID != 0 && p1.IsPeerUp(2) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if firstSID == 0 {
		t.Fatal("initial PQ handshake did not complete")
	}

	// Stream packets continuously across rekey rollover.
	frame := make([]byte, wire.HeaderSize+16)
	n, err := wire.EncodeDataFrame(frame, []uint8{2}, 0, []byte("rekey-stream-pkt"))
	if err != nil {
		t.Fatalf("EncodeDataFrame: %v", err)
	}
	var sent int64
	var newSID uint32
	rollDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(rollDeadline) {
		if err := p1.SendData(2, frame[:n]); err != nil {
			t.Fatalf("SendData failed during rekey: %v", err)
		}
		sent++
		cur := p1.ActiveRXSessionID(2)
		if cur != 0 && cur != firstSID {
			newSID = cur
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if newSID == 0 {
		t.Fatalf("expected seamless rekey to rotate rxSID from %d", firstSID)
	}
	// Send a few more packets on the new session.
	for range 5 {
		if err := p1.SendData(2, frame[:n]); err != nil {
			t.Fatalf("SendData on new session failed: %v", err)
		}
		sent++
	}
	waitRecv := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitRecv) && recvCount.Load() < sent {
		time.Sleep(20 * time.Millisecond)
	}
	if got := recvCount.Load(); got != sent {
		t.Fatalf("expected 0 packet loss across rekey: sent=%d recv=%d", sent, got)
	}
}

func TestHandshakeSecurityRejections(t *testing.T) {
	caCert, caKey, err := pki.GenerateCA("CA1", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	otherCA, otherKey, err := pki.GenerateCA("CA2", 0)
	if err != nil {
		t.Fatalf("GenerateCA other: %v", err)
	}
	c1, k1, err := pki.IssueNodeCert(caCert, caKey, 1, "n1", 0)
	if err != nil {
		t.Fatalf("IssueNodeCert 1: %v", err)
	}
	c2, k2, err := pki.IssueNodeCert(caCert, caKey, 2, "n2", 0)
	if err != nil {
		t.Fatalf("IssueNodeCert 2: %v", err)
	}
	badC, badK, err := pki.IssueNodeCert(otherCA, otherKey, 1, "n1", 0)
	if err != nil {
		t.Fatalf("IssueNodeCert bad: %v", err)
	}

	caPool, leaf2, priv2, err := pki.LoadIdentity(caCert, c2, k2)
	if err != nil {
		t.Fatalf("LoadIdentity 2: %v", err)
	}
	_, leaf1, priv1, err := pki.LoadIdentity(caCert, c1, k1)
	if err != nil {
		t.Fatalf("LoadIdentity 1: %v", err)
	}
	_, badLeaf1, badPriv1, err := pki.LoadIdentity(otherCA, badC, badK)
	if err != nil {
		t.Fatalf("LoadIdentity bad: %v", err)
	}

	now := time.Now()
	reassembleFull := func(chunks [][]byte) []byte {
		var out []byte
		for _, ch := range chunks {
			out = append(out, ch[hsChunkHeaderSize:]...)
		}
		return out
	}

	// 1. Wrong CA rejected.
	badPend, err := buildHandshakeInit(1, 2, badLeaf1, badPriv1, now)
	if err != nil {
		t.Fatalf("buildHandshakeInit bad CA: %v", err)
	}
	if _, _, err := processHandshakeInit(badPend.hsID, reassembleFull(badPend.rawChunks), 2, caPool, leaf2, priv2, newInitReplayCache(), nil, nil, now); err == nil {
		t.Fatal("expected wrong CA init to be rejected")
	}

	// 2. Tampered signature rejected.
	tamperPend, err := buildHandshakeInit(1, 2, leaf1, priv1, now)
	if err != nil {
		t.Fatalf("buildHandshakeInit tamper: %v", err)
	}
	tamperPayload := reassembleFull(tamperPend.rawChunks)
	tamperPayload[len(tamperPayload)-1] ^= 0xFF
	if _, _, err := processHandshakeInit(tamperPend.hsID, tamperPayload, 2, caPool, leaf2, priv2, newInitReplayCache(), nil, nil, now); err == nil {
		t.Fatal("expected tampered init signature to be rejected")
	}

	// 3. Wrong expectedRespID rejected.
	wrongDstPend, err := buildHandshakeInit(1, 9, leaf1, priv1, now)
	if err != nil {
		t.Fatalf("buildHandshakeInit wrong dst: %v", err)
	}
	if _, _, err := processHandshakeInit(wrongDstPend.hsID, reassembleFull(wrongDstPend.rawChunks), 2, caPool, leaf2, priv2, newInitReplayCache(), nil, nil, now); err == nil {
		t.Fatal("expected wrong expectedRespID init to be rejected")
	}

	// 4. Stale timestamp (> 120s) rejected.
	stalePend, err := buildHandshakeInit(1, 2, leaf1, priv1, now.Add(-180*time.Second))
	if err != nil {
		t.Fatalf("buildHandshakeInit stale: %v", err)
	}
	if _, _, err := processHandshakeInit(stalePend.hsID, reassembleFull(stalePend.rawChunks), 2, caPool, leaf2, priv2, newInitReplayCache(), nil, nil, now); !errors.Is(err, errClockSkew) {
		t.Fatalf("expected errClockSkew for stale init, got %v", err)
	}

	// 5. Replayed init nonce rejected.
	rc := newInitReplayCache()
	validPend, err := buildHandshakeInit(1, 2, leaf1, priv1, now)
	if err != nil {
		t.Fatalf("buildHandshakeInit valid: %v", err)
	}
	validPayload := reassembleFull(validPend.rawChunks)
	if _, _, err := processHandshakeInit(validPend.hsID, validPayload, 2, caPool, leaf2, priv2, rc, nil, nil, now); err != nil {
		t.Fatalf("expected first valid init accepted, got %v", err)
	}
	if _, _, err := processHandshakeInit(validPend.hsID, validPayload, 2, caPool, leaf2, priv2, rc, nil, nil, now); !errors.Is(err, errInitReplayed) {
		t.Fatalf("expected errInitReplayed on duplicate init, got %v", err)
	}
}

func TestDatagramTooLargeError(t *testing.T) {
	caCert, caKey, err := pki.GenerateCA("DTL Test", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	c1, k1, _ := pki.IssueNodeCert(caCert, caKey, 1, "n1", 0)
	c2, k2, _ := pki.IssueNodeCert(caCert, caKey, 2, "n2", 0)

	p1, err := NewPeerPool(Config{NodeID: 1, ListenAddr: "127.0.0.1:0", CAPEM: caCert, CertPEM: c1, KeyPEM: k1, ProbeInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewPeerPool p1: %v", err)
	}
	defer p1.Close()
	p2, err := NewPeerPool(Config{NodeID: 2, ListenAddr: "127.0.0.1:0", CAPEM: caCert, CertPEM: c2, KeyPEM: k2, ProbeInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewPeerPool p2: %v", err)
	}
	defer p2.Close()

	p1.Start()
	p2.Start()
	p2.SyncPeers([]control.PeerInfo{{NodeID: 1, Role: control.RoleOversea, Dial: false}})
	p1.SyncPeers([]control.PeerInfo{{NodeID: 2, Role: control.RoleOversea, Endpoint: p2.LocalAddr().String(), Dial: true}})

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !p1.IsPeerUp(2) {
		time.Sleep(25 * time.Millisecond)
	}
	if !p1.IsPeerUp(2) {
		t.Fatal("peers failed to connect")
	}

	oversized := bytes.Repeat([]byte{0x42}, MaxPlaintextSize+1)
	err = p1.SendData(2, oversized)
	dtl, ok := errors.AsType[*DatagramTooLargeError](err)
	if !ok || dtl.MaxDatagramPayloadSize != MaxPlaintextSize {
		t.Fatalf("expected *DatagramTooLargeError(%d), got %v", MaxPlaintextSize, err)
	}
}

func TestResponderRestartAutoRecovery(t *testing.T) {
	caCert, caKey, err := pki.GenerateCA("Restart Test", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	c1, k1, _ := pki.IssueNodeCert(caCert, caKey, 1, "n1", 0)
	c2, k2, _ := pki.IssueNodeCert(caCert, caKey, 2, "n2", 0)

	p1, err := NewPeerPool(Config{
		NodeID:        1,
		ListenAddr:    "127.0.0.1:0",
		CAPEM:         caCert,
		CertPEM:       c1,
		KeyPEM:        k1,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  120 * time.Millisecond,
		MissLimit:     3,
	})
	if err != nil {
		t.Fatalf("NewPeerPool p1: %v", err)
	}
	defer p1.Close()

	p2, err := NewPeerPool(Config{
		NodeID:        2,
		ListenAddr:    "127.0.0.1:0",
		CAPEM:         caCert,
		CertPEM:       c2,
		KeyPEM:        k2,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPeerPool p2: %v", err)
	}
	respAddr := p2.LocalAddr().String()

	p1.Start()
	p2.Start()
	p2.SyncPeers([]control.PeerInfo{{NodeID: 1, Role: control.RoleOversea, Dial: false}})
	p1.SyncPeers([]control.PeerInfo{{NodeID: 2, Role: control.RoleOversea, Endpoint: respAddr, Dial: true}})

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !p1.IsPeerUp(2) {
		time.Sleep(25 * time.Millisecond)
	}
	oldSID := p1.ActiveRXSessionID(2)
	if oldSID == 0 {
		t.Fatal("initial handshake failed")
	}

	// Kill responder and restart a brand-new instance on the exact same UDP port.
	_ = p2.Close()

	gotCh := make(chan []byte, 1)
	p2New, err := NewPeerPool(Config{
		NodeID:        2,
		ListenAddr:    respAddr,
		CAPEM:         caCert,
		CertPEM:       c2,
		KeyPEM:        k2,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  120 * time.Millisecond,
		OnData: func(from uint8, frame []byte) {
			if from == 1 {
				gotCh <- bytes.Clone(frame)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewPeerPool p2New on %s: %v", respAddr, err)
	}
	defer p2New.Close()
	p2New.Start()
	p2New.SyncPeers([]control.PeerInfo{{NodeID: 1, Role: control.RoleOversea, Dial: false}})

	// Wait for p1 to detect down probes and automatically re-handshake with p2New.
	recoverDeadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(recoverDeadline) {
		curSID := p1.ActiveRXSessionID(2)
		if curSID != 0 && curSID != oldSID && p1.IsPeerUp(2) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if curSID := p1.ActiveRXSessionID(2); curSID == 0 || curSID == oldSID {
		t.Fatalf("initiator did not auto-rehandshake after responder restart (oldSID=%d curSID=%d)", oldSID, curSID)
	}

	payload := []byte("after-restart-ok")
	frame := make([]byte, wire.HeaderSize+len(payload))
	n, _ := wire.EncodeDataFrame(frame, []uint8{2}, 0, payload)
	if err := p1.SendData(2, frame[:n]); err != nil {
		t.Fatalf("SendData after recovery: %v", err)
	}
	select {
	case recv := <-gotCh:
		if !bytes.Equal(recv[wire.HeaderSize:], payload) {
			t.Fatalf("payload mismatch: got %q", recv[wire.HeaderSize:])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for data frame after responder restart recovery")
	}
}

func TestDroppedRespNoZombieDeadlock(t *testing.T) {
	caCert, caKey, err := pki.GenerateCA("DroppedResp Test", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	c1, k1, _ := pki.IssueNodeCert(caCert, caKey, 1, "n1", 0)
	c2, k2, _ := pki.IssueNodeCert(caCert, caKey, 2, "n2", 0)
	_, leaf1, priv1, err := pki.LoadIdentity(caCert, c1, k1)
	if err != nil {
		t.Fatalf("LoadIdentity 1: %v", err)
	}

	gotData := make(chan []byte, 4)
	p1, err := NewPeerPool(Config{
		NodeID:        1,
		ListenAddr:    "127.0.0.1:0",
		CAPEM:         caCert,
		CertPEM:       c1,
		KeyPEM:        k1,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  200 * time.Millisecond,
		MissLimit:     3,
		IdleTimeout:   350 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPeerPool p1: %v", err)
	}
	defer p1.Close()

	p2, err := NewPeerPool(Config{
		NodeID:        2,
		ListenAddr:    "127.0.0.1:0",
		CAPEM:         caCert,
		CertPEM:       c2,
		KeyPEM:        k2,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  200 * time.Millisecond,
		MissLimit:     3,
		IdleTimeout:   350 * time.Millisecond,
		OnData: func(from uint8, frame []byte) {
			if from == 1 {
				gotData <- bytes.Clone(frame)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewPeerPool p2: %v", err)
	}
	defer p2.Close()

	p1.Start()
	p2.Start()
	p2.SyncPeers([]control.PeerInfo{{NodeID: 1, Role: control.RoleOversea, Dial: false}})
	p1.SyncPeers([]control.PeerInfo{{NodeID: 2, Role: control.RoleOversea, Endpoint: p2.LocalAddr().String(), Dial: true}})

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if p1.IsPeerUp(2) && p2.IsPeerUp(1) && p2.ActiveRXSessionID(1) != 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	origRespRX := p2.ActiveRXSessionID(1)
	if origRespRX == 0 || !p1.IsPeerUp(2) || !p2.IsPeerUp(1) {
		t.Fatal("initial session did not come up")
	}

	// Simulate an Init arriving at responder p2 from a third socket whose Resp never reaches p1.
	spoofConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP spoof: %v", err)
	}
	defer spoofConn.Close()
	p2Addr := p2.LocalAddr().(*net.UDPAddr)

	pend, err := buildHandshakeInit(1, 2, leaf1, priv1, time.Now())
	if err != nil {
		t.Fatalf("buildHandshakeInit: %v", err)
	}
	for _, ch := range pend.rawChunks {
		if _, err := spoofConn.WriteToUDP(ch, p2Addr); err != nil {
			t.Fatalf("WriteToUDP init chunk: %v", err)
		}
	}

	readResp := func() int {
		_ = spoofConn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		buf := make([]byte, 2048)
		count := 0
		for {
			n, _, err := spoofConn.ReadFromUDP(buf)
			if err != nil {
				break
			}
			if n >= hsChunkHeaderSize && buf[4] == hsMagic0 && buf[5] == hsMagic1 && buf[6] == hsMsgResp {
				count++
			}
			_ = spoofConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		}
		return count
	}
	firstRespChunks := readResp()
	if firstRespChunks == 0 {
		t.Fatal("expected responder to emit initial Resp chunks")
	}

	// Responder must keep original active session (not switch before initiator confirms).
	if got := p2.ActiveRXSessionID(1); got != origRespRX {
		t.Fatalf("responder prematurely switched rxSID from %d to %d before key confirmation", origRespRX, got)
	}

	// Resending the exact same Init chunks within recentRespTTL must trigger cached Resp retry.
	for _, ch := range pend.rawChunks {
		if _, err := spoofConn.WriteToUDP(ch, p2Addr); err != nil {
			t.Fatalf("WriteToUDP retry chunk: %v", err)
		}
	}
	retryRespChunks := readResp()
	if retryRespChunks != firstRespChunks {
		t.Fatalf("expected cached Resp retry (%d chunks), got %d", firstRespChunks, retryRespChunks)
	}

	// Wait past IdleTimeout + 250ms while confirming both peers stay healthy with zero zombie deadlock.
	time.Sleep(600 * time.Millisecond)
	if !p1.IsPeerUp(2) || !p2.IsPeerUp(1) {
		t.Fatalf("zombie deadlock detected: p1->2=%v p2->1=%v", p1.IsPeerUp(2), p2.IsPeerUp(1))
	}
	if got := p2.ActiveRXSessionID(1); got != origRespRX {
		t.Fatalf("responder rxSID unexpectedly changed to %d (want %d)", got, origRespRX)
	}

	payload := []byte("still-alive-after-dropped-resp")
	frame := make([]byte, wire.HeaderSize+len(payload))
	fn, _ := wire.EncodeDataFrame(frame, []uint8{2}, 0, payload)
	if err := p1.SendData(2, frame[:fn]); err != nil {
		t.Fatalf("SendData after dropped Resp: %v", err)
	}
	select {
	case recv := <-gotData:
		if !bytes.Equal(recv[wire.HeaderSize:], payload) {
			t.Fatalf("payload mismatch: got %q", recv[wire.HeaderSize:])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for data frame after dropped Resp")
	}
}

func makeFakeChunk(hsID uint64, idx, cnt uint16, payload []byte) []byte {
	pkt := make([]byte, hsChunkHeaderSize+len(payload))
	pkt[4] = hsMagic0
	pkt[5] = hsMagic1
	pkt[6] = hsMsgInit
	binary.BigEndian.PutUint64(pkt[8:16], hsID)
	binary.BigEndian.PutUint16(pkt[16:18], idx)
	binary.BigEndian.PutUint16(pkt[18:20], cnt)
	copy(pkt[hsChunkHeaderSize:], payload)
	return pkt
}

func TestHandshakeReassemblerDoSResistance(t *testing.T) {
	r := newHSReassembler()
	now := time.Now()
	attackerIP := netip.MustParseAddr("198.51.100.1")
	legitAddr := netip.MustParseAddrPort("203.0.113.10:9444")

	// 1. Single IP flooding 200 distinct partial chunks stays capped at hsMaxPendingPerIP (4).
	for i := range 200 {
		addr := netip.AddrPortFrom(attackerIP, uint16(10000+i))
		_, _, _, ok := r.add(addr, makeFakeChunk(uint64(i+1), 0, 2, []byte("spam")), now)
		if ok {
			t.Fatal("partial chunk must not complete")
		}
	}
	r.mu.Lock()
	if got := r.ipCounts[attackerIP]; got > hsMaxPendingPerIP {
		r.mu.Unlock()
		t.Fatalf("attacker IP pending count=%d exceeds cap %d", got, hsMaxPendingPerIP)
	}
	r.mu.Unlock()

	// Legitimate multi-chunk handshake from another IP still completes cleanly.
	_, _, _, ok := r.add(legitAddr, makeFakeChunk(99999, 0, 2, []byte("aaa")), now)
	if ok {
		t.Fatal("expected incomplete on chunk 0")
	}
	_, _, full, ok := r.add(legitAddr, makeFakeChunk(99999, 1, 2, []byte("bbb")), now)
	if !ok || string(full) != "aaabbb" {
		t.Fatalf("legit handshake blocked by attacker flood: ok=%v full=%q", ok, full)
	}

	// 2. Distributed flood of 300 distinct IPs stays bounded at hsMaxPending and evicts oldest.
	for i := range 300 {
		ip := netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i & 0xFF)})
		addr := netip.AddrPortFrom(ip, 9444)
		r.add(addr, makeFakeChunk(uint64(1000+i), 0, 2, []byte("x")), now.Add(time.Duration(i)*time.Microsecond))
	}
	r.mu.Lock()
	if len(r.pending) > hsMaxPending {
		r.mu.Unlock()
		t.Fatalf("global pending count=%d exceeds hsMaxPending=%d", len(r.pending), hsMaxPending)
	}
	r.mu.Unlock()
	// New handshake from legitAddr must still succeed via eviction.
	r.add(legitAddr, makeFakeChunk(88888, 0, 2, []byte("ok")), now.Add(time.Millisecond))
	_, _, full, ok = r.add(legitAddr, makeFakeChunk(88888, 1, 2, []byte("!")), now.Add(time.Millisecond))
	if !ok || string(full) != "ok!" {
		t.Fatalf("legit handshake blocked by distributed flood: ok=%v full=%q", ok, full)
	}
}

func TestRevokedCertificateRejected(t *testing.T) {
	caCert, caKey, err := pki.GenerateCA("Revoke Test", 0)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	c1, k1, _ := pki.IssueNodeCert(caCert, caKey, 1, "n1", 0)
	c2, k2, _ := pki.IssueNodeCert(caCert, caKey, 2, "n2", 0)
	_, leaf1, _, err := pki.LoadIdentity(caCert, c1, k1)
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	serial1 := pki.FormatSerial(leaf1.SerialNumber)

	p1, err := NewPeerPool(Config{NodeID: 1, ListenAddr: "127.0.0.1:0", CAPEM: caCert, CertPEM: c1, KeyPEM: k1, ProbeInterval: 80 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewPeerPool p1: %v", err)
	}
	defer p1.Close()
	p2, err := NewPeerPool(Config{NodeID: 2, ListenAddr: "127.0.0.1:0", CAPEM: caCert, CertPEM: c2, KeyPEM: k2, ProbeInterval: 80 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewPeerPool p2: %v", err)
	}
	defer p2.Close()

	p1.Start()
	p2.Start()
	p2.SyncPeers([]control.PeerInfo{{NodeID: 1, Role: control.RoleOversea, Dial: false}})
	p1.SyncPeers([]control.PeerInfo{{NodeID: 2, Role: control.RoleOversea, Endpoint: p2.LocalAddr().String(), Dial: true}})

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && (!p1.IsPeerUp(2) || !p2.IsPeerUp(1)) {
		time.Sleep(25 * time.Millisecond)
	}
	if !p1.IsPeerUp(2) || !p2.IsPeerUp(1) {
		t.Fatal("expected initial session up before revocation")
	}

	// Revoking node 1 on responder p2 must immediately drop the live session.
	if err := p2.SetRevokedSerials([]string{serial1}); err != nil {
		t.Fatalf("SetRevokedSerials: %v", err)
	}
	if p2.IsPeerUp(1) || p2.ActiveRXSessionID(1) != 0 {
		t.Fatal("expected live session for revoked peer 1 to be torn down immediately")
	}
}
