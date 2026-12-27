package forward

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestManagerTCPAndUDP(t *testing.T) {
	// TCP echo server.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	// UDP echo server.
	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], addr)
		}
	}()

	mgr, err := NewManager([]Rule{
		{Name: "tcp-echo", Listen: "127.0.0.1:0", Target: tcpLn.Addr().String(), Proto: "tcp"},
		{Name: "udp-echo", Listen: "127.0.0.1:0", Target: udpEcho.LocalAddr().String(), Proto: "udp", IdleTimeoutSec: 5},
	}, 0, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.Start()

	// Verify TCP bidirectional forwarding + half-close.
	tc, err := net.DialTimeout("tcp", mgr.TCPAddrs()[0].String(), 2*time.Second)
	if err != nil {
		t.Fatalf("tcp dial: %v", err)
	}
	payload := []byte("hello-quiver-tcp-forward")
	if _, err := tc.Write(payload); err != nil {
		t.Fatalf("tcp write: %v", err)
	}
	if tcpConn, ok := tc.(*net.TCPConn); ok {
		_ = tcpConn.CloseWrite()
	}
	got, err := io.ReadAll(tc)
	_ = tc.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("tcp echo mismatch: got=%q err=%v", got, err)
	}

	// Verify UDP bidirectional forwarding.
	uc, err := net.DialUDP("udp", nil, mgr.UDPAddrs()[0].(*net.UDPAddr))
	if err != nil {
		t.Fatalf("udp dial: %v", err)
	}
	defer uc.Close()
	udpMsg := []byte("hello-quiver-udp-forward")
	if _, err := uc.Write(udpMsg); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, err := uc.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], udpMsg) {
		t.Fatalf("udp echo mismatch: got=%q err=%v", buf[:n], err)
	}

	// Open an idle TCP connection and verify Close() returns promptly without hanging.
	idle, err := net.DialTimeout("tcp", mgr.TCPAddrs()[0].String(), 2*time.Second)
	if err != nil {
		t.Fatalf("idle tcp dial: %v", err)
	}
	defer idle.Close()

	done := make(chan struct{})
	go func() {
		_ = mgr.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Manager.Close hung with open idle TCP connection")
	}
}

func TestTCPForwardMaxConns(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	mgr, err := NewManager([]Rule{
		{Name: "capped", Listen: "127.0.0.1:0", Target: tcpLn.Addr().String(), Proto: "tcp", MaxTCPConns: 2},
	}, 0, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.Start()
	defer mgr.Close()

	addr := mgr.TCPAddrs()[0].String()
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()

	// Verify both slots are actively occupied.
	for _, c := range []net.Conn{c1, c2} {
		if _, err := c.Write([]byte("hi")); err != nil {
			t.Fatalf("write active: %v", err)
		}
		var b [2]byte
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, b[:]); err != nil {
			t.Fatalf("read active: %v", err)
		}
	}

	// 3rd connection must be rejected (closed immediately).
	c3, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err == nil {
		_ = c3.SetReadDeadline(time.Now().Add(1 * time.Second))
		var b [1]byte
		_, rerr := c3.Read(b[:])
		_ = c3.Close()
		if rerr == nil {
			t.Fatal("expected 3rd connection beyond MaxTCPConns=2 to be closed")
		}
	}

	// Closing c1 frees a slot so a new connection succeeds.
	_ = c1.Close()
	time.Sleep(50 * time.Millisecond)
	c4, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c4 after release: %v", err)
	}
	defer c4.Close()
	if _, err := c4.Write([]byte("ok")); err != nil {
		t.Fatalf("write c4: %v", err)
	}
	var b [2]byte
	_ = c4.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c4, b[:]); err != nil || string(b[:]) != "ok" {
		t.Fatalf("read c4: got=%q err=%v", b[:], err)
	}
}
