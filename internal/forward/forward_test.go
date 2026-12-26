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
