package controller

import (
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/soasurs/quiver/internal/control"
)

const (
	historyMaxPoints = 720 // 5s sampling interval * 720 = 1 hour
	historyMaxLinks  = 8192
)

// HistoryPoint stores one sampled metric point for a directed peer link.
type HistoryPoint struct {
	TS       int64   `json:"ts"`
	Up       bool    `json:"up"`
	RTTP50Ms float64 `json:"rtt_p50_ms"`
	RTTP95Ms float64 `json:"rtt_p95_ms"`
	JitterMs float64 `json:"jitter_ms"`
	LossPct  float64 `json:"loss_pct"`
	TxBps    uint64  `json:"tx_bps"`
	RxBps    uint64  `json:"rx_bps"`
}

// TotalPoint stores one cluster-wide aggregate metric sample.
type TotalPoint struct {
	TS         int64  `json:"ts"`
	TxBps      uint64 `json:"tx_bps"`
	RxBps      uint64 `json:"rx_bps"`
	UpLinks    int    `json:"up_links"`
	TotalLinks int    `json:"total_links"`
}

type ringBuf[T any] struct {
	buf   []T
	head  int
	count int
}

func (r *ringBuf[T]) push(v T, maxLen int) {
	if len(r.buf) < maxLen {
		r.buf = append(r.buf, v)
		r.count = len(r.buf)
		return
	}
	r.buf[r.head] = v
	r.head = (r.head + 1) % maxLen
	r.count = maxLen
}

func (r *ringBuf[T]) snapshotSince(cutoff int64, getTS func(T) int64) []T {
	if r.count == 0 {
		return nil
	}
	out := make([]T, 0, r.count)
	start := r.head
	for i := range r.count {
		v := r.buf[(start+i)%len(r.buf)]
		if getTS(v) >= cutoff {
			out = append(out, v)
		}
	}
	return out
}

type metricsHistory struct {
	mu    sync.RWMutex
	max   int
	links map[string]*ringBuf[HistoryPoint]
	total ringBuf[TotalPoint]
}

func newMetricsHistory(maxPoints int) *metricsHistory {
	if maxPoints <= 0 {
		maxPoints = historyMaxPoints
	}
	return &metricsHistory{
		max:   maxPoints,
		links: make(map[string]*ringBuf[HistoryPoint]),
	}
}

func normHistoryFamily(f string) string {
	if f == "" {
		return control.LinkFamilyV4
	}
	return f
}

func (h *metricsHistory) Record(now time.Time, reports []control.LinkReport) {
	ts := now.Unix()
	var totalTx, totalRx uint64
	upLinks := 0
	totalLinks := 0

	h.mu.Lock()
	defer h.mu.Unlock()

	for _, rep := range reports {
		for _, m := range rep.Links {
			totalLinks++
			if m.Up {
				upLinks++
			}
			totalTx += m.TxBps
			totalRx += m.RxBps

			fam := normHistoryFamily(m.Family)
			key := fmt.Sprintf("%d-%d-%s", rep.NodeID, m.PeerID, fam)
			rb, ok := h.links[key]
			if !ok {
				if len(h.links) >= historyMaxLinks {
					continue
				}
				rb = &ringBuf[HistoryPoint]{}
				h.links[key] = rb
			}
			rb.push(HistoryPoint{
				TS:       ts,
				Up:       m.Up,
				RTTP50Ms: m.RTTP50Ms,
				RTTP95Ms: m.RTTP95Ms,
				JitterMs: m.JitterMs,
				LossPct:  m.LossPct,
				TxBps:    m.TxBps,
				RxBps:    m.RxBps,
			}, h.max)
		}
	}

	h.total.push(TotalPoint{
		TS:         ts,
		TxBps:      totalTx,
		RxBps:      totalRx,
		UpLinks:    upLinks,
		TotalLinks: totalLinks,
	}, h.max)
}

func (h *metricsHistory) SnapshotTotal(now time.Time, windowSec int) []TotalPoint {
	cutoff := now.Unix() - int64(windowSec)
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := h.total.snapshotSince(cutoff, func(p TotalPoint) int64 { return p.TS })
	if out == nil {
		return []TotalPoint{}
	}
	return out
}

func (h *metricsHistory) SnapshotPair(now time.Time, a, b uint8, windowSec int) map[string][]HistoryPoint {
	cutoff := now.Unix() - int64(windowSec)
	keys := []string{
		fmt.Sprintf("%d-%d-%s", a, b, control.LinkFamilyV4),
		fmt.Sprintf("%d-%d-%s", b, a, control.LinkFamilyV4),
		fmt.Sprintf("%d-%d-%s", a, b, control.LinkFamilyV6),
		fmt.Sprintf("%d-%d-%s", b, a, control.LinkFamilyV6),
	}
	slices.Sort(keys)

	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[string][]HistoryPoint, 4)
	for _, k := range keys {
		rb := h.links[k]
		if rb == nil {
			continue
		}
		pts := rb.snapshotSince(cutoff, func(p HistoryPoint) int64 { return p.TS })
		if len(pts) > 0 {
			out[k] = pts
		}
	}
	return out
}
