package fib

import (
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"github.com/soasurs/quiver/internal/control"
)

func TestLookupLPMAndFastReroute(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "fib_cache.json")
	store := NewStore(cache)

	entries := []control.FibEntry{
		{Prefix: "10.200.0.0/16", DstNodeID: 1, PrimaryPath: []uint8{101, 1}, BackupPath: []uint8{102, 1}},
		{Prefix: "10.200.4.0/24", DstNodeID: 4, PrimaryPath: []uint8{101, 4}, BackupPath: []uint8{102, 4}},
		{Prefix: "fd20:200:1::/48", DstNodeID: 1, PrimaryPath: []uint8{101, 1}, BackupPath: []uint8{102, 1}},
	}
	applied, err := store.Replace(5, entries)
	if err != nil || !applied {
		t.Fatalf("Replace: applied=%v err=%v", applied, err)
	}

	// Reject stale epoch.
	applied, err = store.Replace(3, nil)
	if err != nil || applied {
		t.Fatalf("expected stale epoch rejected: applied=%v err=%v", applied, err)
	}

	// LPM picks /24 over /16.
	path, backup, ok := store.Lookup(netip.MustParseAddr("10.200.4.42"), func(uint8) bool { return true })
	if !ok || backup || !slices.Equal(path, []uint8{101, 4}) {
		t.Fatalf("unexpected v4 lookup: path=%v backup=%v ok=%v", path, backup, ok)
	}

	// Fast reroute switches to backup when hop 101 is down.
	path, backup, ok = store.Lookup(netip.MustParseAddr("10.200.4.42"), func(id uint8) bool { return id != 101 })
	if !ok || !backup || !slices.Equal(path, []uint8{102, 4}) {
		t.Fatalf("expected fast reroute backup: path=%v backup=%v ok=%v", path, backup, ok)
	}

	// IPv6 lookup.
	path, backup, ok = store.Lookup(netip.MustParseAddr("fd20:200:1::1"), nil)
	if !ok || backup || !slices.Equal(path, []uint8{101, 1}) {
		t.Fatalf("unexpected v6 lookup: path=%v backup=%v ok=%v", path, backup, ok)
	}

	// Restore cache into a fresh store.
	restored := NewStore("")
	if err := restored.LoadCache(cache); err != nil {
		t.Fatalf("LoadCache: %v", err)
	}
	if restored.Epoch() != 5 {
		t.Fatalf("expected epoch 5, got %d", restored.Epoch())
	}
	path, _, ok = restored.Lookup(netip.MustParseAddr("10.200.1.9"), nil)
	if !ok || !slices.Equal(path, []uint8{101, 1}) {
		t.Fatalf("unexpected restored lookup: path=%v ok=%v", path, ok)
	}
}
