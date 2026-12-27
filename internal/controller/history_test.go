package controller

import (
	"testing"
	"time"

	"github.com/soasurs/quiver/internal/control"
)

func TestMetricsHistoryRingBufferAndWindow(t *testing.T) {
	h := newMetricsHistory(historyMaxPoints)
	base := time.Unix(1_700_000_000, 0)

	// Push 725 samples (5 more than capacity 720).
	for i := range historyMaxPoints + 5 {
		ts := base.Add(time.Duration(i*5) * time.Second)
		h.Record(ts, []control.LinkReport{
			{
				NodeID: 1,
				Links: []control.LinkMetrics{
					{PeerID: 4, Family: control.LinkFamilyV4, Up: true, RTTP50Ms: float64(i), RTTP95Ms: float64(i + 1), TxBps: uint64(i * 100), RxBps: uint64(i * 50)},
				},
			},
			{
				NodeID: 4,
				Links: []control.LinkMetrics{
					{PeerID: 1, Family: control.LinkFamilyV4, Up: true, RTTP50Ms: float64(i), TxBps: uint64(i * 50), RxBps: uint64(i * 100)},
				},
			},
		})
	}

	latest := base.Add(time.Duration((historyMaxPoints+4)*5) * time.Second)
	total := h.SnapshotTotal(latest, 7200)
	if len(total) != historyMaxPoints {
		t.Fatalf("expected wrapped ring buffer len=%d, got %d", historyMaxPoints, len(total))
	}
	// Oldest retained sample should be index 5.
	if total[0].TS != base.Add(25*time.Second).Unix() {
		t.Fatalf("expected oldest TS=%d, got %d", base.Add(25*time.Second).Unix(), total[0].TS)
	}
	if total[len(total)-1].TS != latest.Unix() {
		t.Fatalf("expected newest TS=%d, got %d", latest.Unix(), total[len(total)-1].TS)
	}

	pair := h.SnapshotPair(latest, 1, 4, 60)
	pts := pair["1-4-v4"]
	if len(pts) != 13 { // 0..60s inclusive at 5s steps
		t.Fatalf("expected 13 points in 60s window, got %d", len(pts))
	}
	if pts[len(pts)-1].RTTP50Ms != float64(historyMaxPoints+4) {
		t.Fatalf("unexpected latest RTT=%v", pts[len(pts)-1].RTTP50Ms)
	}
}
