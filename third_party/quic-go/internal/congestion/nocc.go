package congestion

import (
	"math"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

type noCCSender struct{}

var _ SendAlgorithm = noCCSender{}

// NewNoCCSender returns a SendAlgorithm that disables outer congestion control and pacing.
// Intended exclusively for L3 tunnels carrying unreliable QUIC DATAGRAM frames where inner
// protocols (e.g., TCP BBR / Cubic) run their own end-to-end congestion control.
func NewNoCCSender() SendAlgorithm {
	return noCCSender{}
}

func (noCCSender) TimeUntilSend() monotime.Time                { return 0 }
func (noCCSender) HasPacingBudget(monotime.Time) bool          { return true }
func (noCCSender) OnPacketSent(monotime.Time, protocol.PacketNumber, protocol.ByteCount, bool) {}
func (noCCSender) CanSend(protocol.ByteCount) bool             { return true }
func (noCCSender) GetCongestionWindow() protocol.ByteCount     { return math.MaxInt32 }
func (noCCSender) MaybeExitSlowStart()                         {}
func (noCCSender) OnPacketAcked(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount, monotime.Time) {
}
func (noCCSender) OnCongestionEvent(protocol.PacketNumber)                       {}
func (noCCSender) OnECNCongestionEvent(protocol.PacketNumber, int64, monotime.Time) {}
func (noCCSender) OnSpuriousLoss(protocol.PacketNumber)                          {}
func (noCCSender) SetMaxDatagramSize(protocol.ByteCount)                         {}
