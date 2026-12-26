package transport

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/pki"
	"github.com/soasurs/quiver/internal/wire"
)

func TestPeerPoolDatagramAndProbe(t *testing.T) {
	caCert, caKey, err := pki.GenerateCA("Test", 0)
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

	gotCh := make(chan []byte, 1)
	var p2Down atomic.Bool

	p1, err := NewPeerPool(Config{
		NodeID:        1,
		ListenAddr:    "127.0.0.1:0",
		CAPEM:         caCert,
		CertPEM:       c1,
		KeyPEM:        k1,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  150 * time.Millisecond,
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
		ProbeTimeout:  150 * time.Millisecond,
		MissLimit:     3,
		OnData: func(from uint8, frame []byte) {
			if from == 1 {
				gotCh <- bytes.Clone(frame)
			}
		},
		OnLinkChange: func(peerID uint8, up bool) {
			if peerID == 1 && !up {
				p2Down.Store(true)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewPeerPool p2: %v", err)
	}
	defer p2.Close()

	p1.Start()
	p2.Start()

	p2.SyncPeers([]control.PeerInfo{{NodeID: 1, Role: control.RoleRelay, Endpoint: p1.LocalAddr().String(), Dial: false}})
	p1.SyncPeers([]control.PeerInfo{{NodeID: 2, Role: control.RoleOversea, Endpoint: p2.LocalAddr().String(), Dial: true}})

	// Wait for session and at least one probe round.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ms := p1.SnapshotMetrics()
		if len(ms) == 1 && ms[0].Up && ms[0].RTTP50Ms > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !p1.IsPeerUp(2) || !p2.IsPeerUp(1) {
		t.Fatalf("peers did not connect: p1->2=%v p2->1=%v", p1.IsPeerUp(2), p2.IsPeerUp(1))
	}

	payload := []byte("quiver-datagram-test")
	frame := make([]byte, wire.HeaderSize+len(payload))
	n, err := wire.EncodeDataFrame(frame, []uint8{2}, 0, payload)
	if err != nil {
		t.Fatalf("EncodeDataFrame: %v", err)
	}
	if err := p1.SendData(2, frame[:n]); err != nil {
		t.Fatalf("SendData: %v", err)
	}

	select {
	case recv := <-gotCh:
		if !bytes.Equal(recv[wire.HeaderSize:], payload) {
			t.Fatalf("payload mismatch: got %q", recv[wire.HeaderSize:])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for datagram")
	}

	// Verify down detection when p1 closes.
	_ = p1.Close()
	downDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(downDeadline) && !p2Down.Load() {
		time.Sleep(25 * time.Millisecond)
	}
	if !p2Down.Load() {
		t.Fatal("expected p2 to detect p1 disconnect")
	}
}
