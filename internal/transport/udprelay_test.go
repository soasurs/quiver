package transport

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestUDPRelayForwardAndReap(t *testing.T) {
	// Echo backend simulating the controller UDP socket.
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], addr)
		}
	}()

	relay, err := NewUDPRelay(UDPRelayConfig{
		ListenAddr:  "127.0.0.1:0",
		TargetAddr:  echo.LocalAddr().String(),
		IdleTimeout: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewUDPRelay: %v", err)
	}
	relay.Start()
	defer relay.Close()

	client, err := net.DialUDP("udp", nil, relay.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer client.Close()

	msg := []byte("quiver-ctrl-udp-relay")
	if _, err := client.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("echo mismatch: got %q want %q", buf[:n], msg)
	}

	// Wait for idle reaper to clean up the session.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		relay.mu.Lock()
		cnt := len(relay.sessions)
		relay.mu.Unlock()
		if cnt == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("expected idle relay session to be reaped")
}
