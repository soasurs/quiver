package transport

import (
	"bytes"
	"encoding/binary"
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

	// Verify multi-packet burst forwards cleanly with 0 loss.
	const burst = 100
	seen := make([]bool, burst)
	for i := range burst {
		var pkt [16]byte
		binary.BigEndian.PutUint32(pkt[0:4], uint32(i))
		copy(pkt[4:], "burst-echo!!")
		if _, err := client.Write(pkt[:]); err != nil {
			t.Fatalf("burst write %d: %v", i, err)
		}
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := 0
	for got < burst {
		n, err := client.Read(buf)
		if err != nil {
			t.Fatalf("burst read %d/%d: %v", got, burst, err)
		}
		if n != 16 {
			t.Fatalf("burst pkt len=%d want 16", n)
		}
		idx := int(binary.BigEndian.Uint32(buf[0:4]))
		if idx < 0 || idx >= burst || seen[idx] {
			t.Fatalf("unexpected/dup burst index %d", idx)
		}
		seen[idx] = true
		got++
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

func TestUDPRelayMaxSessionsLRUEviction(t *testing.T) {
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
		IdleTimeout: 30 * time.Second,
		MaxSessions: 4,
	})
	if err != nil {
		t.Fatalf("NewUDPRelay: %v", err)
	}
	relay.Start()
	defer relay.Close()

	relayAddr := relay.LocalAddr().(*net.UDPAddr)
	var lastClient *net.UDPConn
	var buf [64]byte
	for i := range 10 {
		c, err := net.DialUDP("udp", nil, relayAddr)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		defer c.Close()
		msg := []byte{byte('a' + i)}
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(buf[:])
		if err != nil || !bytes.Equal(buf[:n], msg) {
			t.Fatalf("echo %d failed: n=%d err=%v", i, n, err)
		}
		lastClient = c
		time.Sleep(5 * time.Millisecond)
	}
	_ = lastClient

	relay.mu.Lock()
	cnt := len(relay.sessions)
	relay.mu.Unlock()
	if cnt > 4 {
		t.Fatalf("expected active sessions <= 4, got %d", cnt)
	}
}

func TestUDPRelayUpdateConfig(t *testing.T) {
	startTagEcho := func(tag string) *net.UDPConn {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("listen echo %s: %v", tag, err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				resp := append([]byte(tag+":"), buf[:n]...)
				_, _ = conn.WriteToUDP(resp, addr)
			}
		}()
		return conn
	}

	echoA := startTagEcho("A")
	echoB := startTagEcho("B")

	relay, err := NewUDPRelay(UDPRelayConfig{
		ListenAddr:  "127.0.0.1:0",
		TargetAddr:  echoA.LocalAddr().String(),
		IdleTimeout: 30 * time.Second,
		MaxSessions: 4,
	})
	if err != nil {
		t.Fatalf("NewUDPRelay: %v", err)
	}
	relay.Start()
	defer relay.Close()

	relayAddr := relay.LocalAddr().(*net.UDPAddr)
	sendAndRecv := func(c *net.UDPConn, msg string) string {
		t.Helper()
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatalf("write: %v", err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		return string(buf[:n])
	}

	c1, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()

	if got := sendAndRecv(c1, "ping"); got != "A:ping" {
		t.Fatalf("initial echo=%q want %q", got, "A:ping")
	}

	// Invalid target must fail without disrupting forwarding.
	if err := relay.UpdateConfig("not-a-valid-addr", 30*time.Second, 4); err == nil {
		t.Fatal("expected invalid UpdateConfig target to fail")
	}
	if got := sendAndRecv(c1, "still-a"); got != "A:still-a" {
		t.Fatalf("post-error echo=%q want %q", got, "A:still-a")
	}

	// Switching target routes subsequent datagrams to echoB on the same listen socket.
	if err := relay.UpdateConfig(echoB.LocalAddr().String(), 30*time.Second, 4); err != nil {
		t.Fatalf("UpdateConfig target B: %v", err)
	}
	if got := sendAndRecv(c1, "to-b"); got != "B:to-b" {
		t.Fatalf("switched echo=%q want %q", got, "B:to-b")
	}

	// Open 3 more clients (4 total) and shrink maxSessions to 2 -> must evict down to 2.
	for i := range 3 {
		c, err := net.DialUDP("udp", nil, relayAddr)
		if err != nil {
			t.Fatalf("dial extra %d: %v", i, err)
		}
		defer c.Close()
		if got := sendAndRecv(c, "x"); got != "B:x" {
			t.Fatalf("extra echo=%q want %q", got, "B:x")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := relay.UpdateConfig(echoB.LocalAddr().String(), 30*time.Second, 2); err != nil {
		t.Fatalf("UpdateConfig shrink maxSessions: %v", err)
	}
	relay.mu.Lock()
	cnt := len(relay.sessions)
	relay.mu.Unlock()
	if cnt > 2 {
		t.Fatalf("expected active sessions <= 2 after shrink, got %d", cnt)
	}

	// Rapidly toggle targets while packets are actively flowing (verified under -race).
	targetA := echoA.LocalAddr().(*net.UDPAddr).AddrPort()
	targetB := echoB.LocalAddr().(*net.UDPAddr).AddrPort()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 20 {
			if i%2 == 0 {
				relay.UpdateResolvedConfig(targetA, 30*time.Second, 4)
			} else {
				relay.UpdateResolvedConfig(targetB, 30*time.Second, 4)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	for range 40 {
		_, _ = c1.Write([]byte("race"))
		time.Sleep(time.Millisecond)
	}
	<-done
	relay.UpdateResolvedConfig(targetB, 30*time.Second, 4)
	if _, err := c1.Write([]byte("final")); err != nil {
		t.Fatalf("write final: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	gotFinal := false
	for {
		n, err := c1.Read(buf)
		if err != nil {
			t.Fatalf("waiting for B:final: %v", err)
		}
		if string(buf[:n]) == "B:final" {
			gotFinal = true
			break
		}
	}
	if !gotFinal {
		t.Fatal("did not receive B:final after concurrent target toggles")
	}
}
