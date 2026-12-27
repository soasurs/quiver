package transport

import (
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/cpu"

	"github.com/soasurs/quiver/internal/control"
)

const (
	defaultWindowDuration = 30 * time.Second
	defaultMissThreshold  = 5
)

type probeSample struct {
	at    time.Time
	rttMs float64
	ok    bool
}

type probeTracker struct {
	mu           sync.Mutex
	peerID       uint8
	family       string
	window       time.Duration
	missLimit    int
	up           atomic.Bool
	consecMisses int
	nextSeq      uint32
	pending      map[uint32]time.Time
	samples      []probeSample
	_            cpu.CacheLinePad
	txBytes      atomic.Uint64
	_            cpu.CacheLinePad
	rxBytes      atomic.Uint64
	_            cpu.CacheLinePad
	lastRateAt   time.Time
	lastTxBytes  uint64
	lastRxBytes  uint64
	txBps        uint64
	rxBps        uint64
}

func newProbeTracker(peerID uint8, family string, window time.Duration, missLimit int) *probeTracker {
	if window <= 0 {
		window = defaultWindowDuration
	}
	if missLimit <= 0 {
		missLimit = defaultMissThreshold
	}
	return &probeTracker{
		peerID:     peerID,
		family:     family,
		window:     window,
		missLimit:  missLimit,
		pending:    make(map[uint32]time.Time),
		lastRateAt: time.Now(),
	}
}

func (p *probeTracker) setConnected(up bool) (flipped bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.up.Load() == up {
		return false
	}
	p.up.Store(up)
	if up {
		p.consecMisses = 0
		clear(p.pending)
	}
	return true
}

func (p *probeTracker) recordTx(n int) {
	p.txBytes.Add(uint64(n))
}

func (p *probeTracker) recordRx(n int) {
	p.rxBytes.Add(uint64(n))
}

func (p *probeTracker) nextProbe(now time.Time, probeTimeout time.Duration) (seq uint32, flippedDown bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	// Expire timed-out pending probes as losses.
	for s, sentAt := range p.pending {
		if now.Sub(sentAt) >= probeTimeout {
			delete(p.pending, s)
			p.samples = append(p.samples, probeSample{at: now, ok: false})
			p.consecMisses++
			if p.up.Load() && p.consecMisses >= p.missLimit {
				p.up.Store(false)
				flippedDown = true
			}
		}
	}
	p.nextSeq++
	seq = p.nextSeq
	p.pending[seq] = now
	p.pruneLocked(now)
	return seq, flippedDown
}

func (p *probeTracker) recordReply(seq uint32, now time.Time, rttMs float64) (flippedUp bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.pending[seq]; !ok {
		return false
	}
	delete(p.pending, seq)
	p.consecMisses = 0
	p.samples = append(p.samples, probeSample{at: now, rttMs: rttMs, ok: true})
	if !p.up.Load() {
		p.up.Store(true)
		flippedUp = true
	}
	p.pruneLocked(now)
	return flippedUp
}

func (p *probeTracker) pruneLocked(now time.Time) {
	cutoff := now.Add(-p.window)
	idx := 0
	for idx < len(p.samples) && p.samples[idx].at.Before(cutoff) {
		idx++
	}
	if idx > 0 {
		p.samples = slices.Clone(p.samples[idx:])
	}
}

func (p *probeTracker) isUp() bool {
	return p.up.Load()
}

func (p *probeTracker) snapshot(now time.Time) control.LinkMetrics {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneLocked(now)

	tx := p.txBytes.Load()
	rx := p.rxBytes.Load()
	elapsed := now.Sub(p.lastRateAt).Seconds()
	if elapsed >= 0.5 {
		p.txBps = uint64(float64(tx-p.lastTxBytes) * 8.0 / elapsed)
		p.rxBps = uint64(float64(rx-p.lastRxBytes) * 8.0 / elapsed)
		p.lastTxBytes = tx
		p.lastRxBytes = rx
		p.lastRateAt = now
	}

	var rtts []float64
	total := len(p.samples)
	lost := 0
	for _, s := range p.samples {
		if s.ok {
			rtts = append(rtts, s.rttMs)
		} else {
			lost++
		}
	}
	var p50, p95, jit, loss float64
	if total > 0 {
		loss = math.Round(10000.0*float64(lost)/float64(total)) / 100.0
	}
	if len(rtts) > 0 {
		slices.Sort(rtts)
		p50 = round3(percentile(rtts, 0.50))
		p95 = round3(percentile(rtts, 0.95))
		jit = round3(pstdev(rtts))
	}
	return control.LinkMetrics{
		PeerID:   p.peerID,
		Family:   p.family,
		Up:       p.up.Load(),
		RTTP50Ms: p50,
		RTTP95Ms: p95,
		JitterMs: jit,
		LossPct:  loss,
		TxBps:    p.txBps,
		RxBps:    p.rxBps,
	}
}

func percentile(sorted []float64, q float64) float64 {
	if len(sorted) == 1 {
		return sorted[0]
	}
	pos := float64(len(sorted)-1) * q
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return sorted[lo]
	}
	frac := pos - float64(lo)
	return sorted[lo]*(1.0-frac) + sorted[hi]*frac
}

func pstdev(vals []float64) float64 {
	if len(vals) <= 1 {
		return 0
	}
	sum := 0.0
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(len(vals))
	sq := 0.0
	for _, v := range vals {
		d := v - mean
		sq += d * d
	}
	return math.Sqrt(sq / float64(len(vals)))
}

func round3(v float64) float64 {
	return math.Round(v*1000.0) / 1000.0
}
