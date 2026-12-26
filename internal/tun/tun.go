// Package tun defines Quiver's TUN device abstraction, pure-Go Linux implementation,
// in-memory test device, and ICMP/ICMPv6 Packet Too Big generation.
package tun

import (
	"errors"
	"io"
	"sync"
)

// Device abstracts a Layer-3 TUN interface.
type Device interface {
	Name() string
	MTU() int
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Close() error
}

// BatchDevice is optionally implemented by OS TUN devices supporting batched I/O
// and GSO/GRO offload (IFF_VNET_HDR on Linux).
// Callers must reserve at least VirtioNetHdrSize (10 bytes) of headroom before offset
// in every buffer passed to WriteBatch so uncoalesced writes stay zero-copy.
type BatchDevice interface {
	Device
	BatchSize() int
	ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error)
	WriteBatch(bufs [][]byte, sizes []int, offset int) error
}

// ChannelDevice is an in-memory Device used for cross-platform multi-node integration tests.
type ChannelDevice struct {
	name   string
	mtu    int
	inCh   chan []byte
	outCh  chan []byte
	closed chan struct{}
	once   sync.Once
}

// NewChannelDevice constructs an in-memory TUN device.
func NewChannelDevice(name string, mtu int) *ChannelDevice {
	return &ChannelDevice{
		name:   name,
		mtu:    mtu,
		inCh:   make(chan []byte, 64),
		outCh:  make(chan []byte, 64),
		closed: make(chan struct{}),
	}
}

func (c *ChannelDevice) Name() string { return c.name }
func (c *ChannelDevice) MTU() int     { return c.mtu }

// Inject queues an IP packet as if emitted by the local OS kernel toward the agent.
func (c *ChannelDevice) Inject(pkt []byte) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	c.inCh <- cp
}

// Out returns the channel receiving IP packets delivered from the overlay to the local OS kernel.
func (c *ChannelDevice) Out() <-chan []byte {
	return c.outCh
}

func (c *ChannelDevice) Read(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, io.EOF
	case pkt := <-c.inCh:
		if len(pkt) > len(p) {
			return 0, errors.New("tun: read buffer too small")
		}
		return copy(p, pkt), nil
	}
}

func (c *ChannelDevice) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, io.EOF
	default:
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case c.outCh <- cp:
		return len(p), nil
	case <-c.closed:
		return 0, io.EOF
	}
}

func (c *ChannelDevice) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
