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

func startTaggedTCPEcho(t *testing.T, tag string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen %s: %v", tag, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 1024)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if _, err := c.Write(append([]byte(tag+":"), buf[:n]...)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln
}

func startTaggedUDPEcho(t *testing.T, tag string) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("udp listen %s: %v", tag, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(append([]byte(tag+":"), buf[:n]...), addr)
		}
	}()
	return conn
}

func reservePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve tcp: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestManagerReloadLifecycle(t *testing.T) {
	tcpA := startTaggedTCPEcho(t, "TA")
	tcpB := startTaggedTCPEcho(t, "TB")
	udpA := startTaggedUDPEcho(t, "UA")
	udpB := startTaggedUDPEcho(t, "UB")

	tcpListen := reservePort(t)
	udpListenConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("reserve udp: %v", err)
	}
	udpListen := udpListenConn.LocalAddr().String()
	_ = udpListenConn.Close()

	mgr, err := NewManager(nil, 0, nil)
	if err != nil {
		t.Fatalf("NewManager empty: %v", err)
	}
	mgr.Start()
	defer mgr.Close()

	// 1. Add TCP and UDP rules from empty initial state.
	if err := mgr.Reload([]Rule{
		{Name: "t1", Listen: tcpListen, Target: tcpA.Addr().String(), Proto: "tcp", MaxTCPConns: 4},
		{Name: "u1", Listen: udpListen, Target: udpA.LocalAddr().String(), Proto: "udp", IdleTimeoutSec: 10},
	}); err != nil {
		t.Fatalf("Reload add: %v", err)
	}

	tcpRoundTrip := func(c net.Conn, msg string) string {
		t.Helper()
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatalf("tcp write: %v", err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("tcp read: %v", err)
		}
		return string(buf[:n])
	}
	udpRoundTrip := func(addr, msg string) string {
		t.Helper()
		raddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			t.Fatalf("resolve udp: %v", err)
		}
		c, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			t.Fatalf("dial udp: %v", err)
		}
		defer c.Close()
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatalf("udp write: %v", err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("udp read: %v", err)
		}
		return string(buf[:n])
	}

	// Open an existing TCP connection to TA and keep it open across reload.
	keepConn, err := net.DialTimeout("tcp", tcpListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial keepConn: %v", err)
	}
	defer keepConn.Close()
	if got := tcpRoundTrip(keepConn, "1"); got != "TA:1" {
		t.Fatalf("keepConn initial=%q want TA:1", got)
	}
	if got := udpRoundTrip(udpListen, "1"); got != "UA:1" {
		t.Fatalf("udp initial=%q want UA:1", got)
	}

	// 2. Failed reload (duplicate listen / busy port) must leave active forwarders intact.
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("busy listen: %v", err)
	}
	defer busyLn.Close()
	if err := mgr.Reload([]Rule{
		{Name: "t1", Listen: tcpListen, Target: tcpB.Addr().String(), Proto: "tcp"},
		{Name: "busy", Listen: busyLn.Addr().String(), Target: tcpB.Addr().String(), Proto: "tcp"},
	}); err == nil {
		t.Fatal("expected reload with busy port to fail")
	}
	if err := mgr.Reload([]Rule{
		{Name: "dup1", Listen: tcpListen, Target: tcpA.Addr().String(), Proto: "tcp"},
		{Name: "dup2", Listen: tcpListen, Target: tcpB.Addr().String(), Proto: "tcp"},
	}); err == nil {
		t.Fatal("expected reload with duplicate listen to fail")
	}
	checkNew, err := net.DialTimeout("tcp", tcpListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial after failed reload: %v", err)
	}
	if got := tcpRoundTrip(checkNew, "2"); got != "TA:2" {
		_ = checkNew.Close()
		t.Fatalf("after failed reload got=%q want TA:2", got)
	}
	_ = checkNew.Close()

	// 3. In-place target update: existing TCP conn stays on TA, new TCP/UDP traffic hits TB/UB.
	if err := mgr.Reload([]Rule{
		{Name: "t1", Listen: tcpListen, Target: tcpB.Addr().String(), Proto: "tcp", MaxTCPConns: 1},
		{Name: "u1", Listen: udpListen, Target: udpB.LocalAddr().String(), Proto: "udp", IdleTimeoutSec: 10},
	}); err != nil {
		t.Fatalf("Reload update: %v", err)
	}
	if got := tcpRoundTrip(keepConn, "still-a"); got != "TA:still-a" {
		t.Fatalf("existing conn disrupted after update: got=%q want TA:still-a", got)
	}
	// Because keepConn holds 1 active slot and MaxTCPConns was lowered to 1, next conn is rejected.
	cLimited, err := net.DialTimeout("tcp", tcpListen, 2*time.Second)
	if err == nil {
		_ = cLimited.SetReadDeadline(time.Now().Add(1 * time.Second))
		var b [1]byte
		_, rerr := cLimited.Read(b[:])
		_ = cLimited.Close()
		if rerr == nil {
			t.Fatal("expected connection rejected after MaxTCPConns lowered to 1")
		}
	}
	// Raise MaxTCPConns to 4 and confirm new connection hits TB.
	if err := mgr.Reload([]Rule{
		{Name: "t1", Listen: tcpListen, Target: tcpB.Addr().String(), Proto: "tcp", MaxTCPConns: 4},
		{Name: "u1", Listen: udpListen, Target: udpB.LocalAddr().String(), Proto: "udp", IdleTimeoutSec: 10},
	}); err != nil {
		t.Fatalf("Reload raise limit: %v", err)
	}
	newConn, err := net.DialTimeout("tcp", tcpListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial newConn: %v", err)
	}
	defer newConn.Close()
	if got := tcpRoundTrip(newConn, "b"); got != "TB:b" {
		t.Fatalf("new TCP conn got=%q want TB:b", got)
	}
	if got := udpRoundTrip(udpListen, "b"); got != "UB:b" {
		t.Fatalf("new UDP got=%q want UB:b", got)
	}

	// 4. Remove all rules -> listeners close cleanly and active TCP conn terminates.
	if err := mgr.Reload(nil); err != nil {
		t.Fatalf("Reload clear: %v", err)
	}
	if len(mgr.TCPAddrs()) != 0 || len(mgr.UDPAddrs()) != 0 {
		t.Fatalf("expected 0 addrs after clear, got tcp=%d udp=%d", len(mgr.TCPAddrs()), len(mgr.UDPAddrs()))
	}
	_ = keepConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	var b [1]byte
	if _, err := keepConn.Read(b[:]); err == nil {
		t.Fatal("expected keepConn closed after rule removal")
	}
}

func TestMatchesListenKeyWildcard(t *testing.T) {
	if !matchesListenKey("[::]:18080", "[::]:18080", ":18080") {
		t.Fatal("expected :18080 to match bound [::]:18080")
	}
	if !matchesListenKey(":18080", "[::]:18080", "[::]:18080") {
		t.Fatal("expected [::]:18080 to match bound [::]:18080")
	}
	if matchesListenKey("127.0.0.1:18080", "127.0.0.1:18080", ":18080") {
		t.Fatal("must not match specific loopback listener with wildcard :18080")
	}
	if matchesListenKey("[::]:18080", "[::]:18080", ":18081") {
		t.Fatal("must not match different port")
	}
}

func TestManagerReloadProtoNarrowing(t *testing.T) {
	tcpEcho := startTaggedTCPEcho(t, "T")
	udpEcho := startTaggedUDPEcho(t, "U")
	listenAddr := reservePort(t)

	mgr, err := NewManager([]Rule{
		{Name: "both", Listen: listenAddr, Target: tcpEcho.Addr().String(), Proto: "tcp"},
		{Name: "both-u", Listen: listenAddr, Target: udpEcho.LocalAddr().String(), Proto: "udp"},
	}, 0, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.Start()
	defer mgr.Close()

	// Open active TCP connection and ensure switching rule proto to tcp-only keeps TCP alive while closing UDP.
	c, err := net.DialTimeout("tcp", listenAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer c.Close()

	if err := mgr.Reload([]Rule{
		{Name: "both", Listen: listenAddr, Target: tcpEcho.Addr().String(), Proto: "tcp+udp"},
	}); err != nil {
		t.Fatalf("Reload tcp+udp: %v", err)
	}
	if err := mgr.Reload([]Rule{
		{Name: "both", Listen: listenAddr, Target: tcpEcho.Addr().String(), Proto: "tcp"},
	}); err != nil {
		t.Fatalf("Reload narrow to tcp: %v", err)
	}
	if len(mgr.TCPAddrs()) != 1 || len(mgr.UDPAddrs()) != 0 {
		t.Fatalf("expected 1 TCP and 0 UDP after narrowing, got tcp=%d udp=%d", len(mgr.TCPAddrs()), len(mgr.UDPAddrs()))
	}
	if _, err := c.Write([]byte("ok")); err != nil {
		t.Fatalf("tcp write after narrow: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "T:ok" {
		t.Fatalf("existing tcp conn disrupted: got=%q err=%v", buf[:n], err)
	}
}
