package fib

import (
	"fmt"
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

func TestLookupScalableTable1000Routes(t *testing.T) {
	store := NewStore("")
	entries := make([]control.FibEntry, 0, 1040)
	// IPv4 default + overlapping /16, /24, /32 routes.
	entries = append(entries, control.FibEntry{Prefix: "0.0.0.0/0", DstNodeID: 250, PrimaryPath: []uint8{101, 250}, BackupPath: []uint8{102, 250}})
	entries = append(entries, control.FibEntry{Prefix: "10.200.0.0/16", DstNodeID: 1, PrimaryPath: []uint8{101, 1}, BackupPath: []uint8{102, 1}})
	for i := range 256 {
		entries = append(entries, control.FibEntry{
			Prefix:      fmt.Sprintf("10.10.%d.0/24", i),
			DstNodeID:   uint8(i%200 + 1),
			PrimaryPath: []uint8{101, uint8(i%200 + 1)},
			BackupPath:  []uint8{102, uint8(i%200 + 1)},
		})
		entries = append(entries, control.FibEntry{
			Prefix:      fmt.Sprintf("10.200.%d.0/24", i),
			DstNodeID:   uint8(i%200 + 1),
			PrimaryPath: []uint8{101, uint8(i%200 + 1)},
			BackupPath:  []uint8{102, uint8(i%200 + 1)},
		})
	}
	entries = append(entries, control.FibEntry{Prefix: "10.200.4.42/32", DstNodeID: 42, PrimaryPath: []uint8{101, 42}, BackupPath: []uint8{102, 42}})
	// IPv6 overlapping /32, /48, /64, /128 routes.
	entries = append(entries, control.FibEntry{Prefix: "fd20::/32", DstNodeID: 1, PrimaryPath: []uint8{101, 1}, BackupPath: []uint8{102, 1}})
	for i := range 256 {
		entries = append(entries, control.FibEntry{
			Prefix:      fmt.Sprintf("fd20:200:%x::/48", i),
			DstNodeID:   uint8(i%200 + 1),
			PrimaryPath: []uint8{101, uint8(i%200 + 1)},
			BackupPath:  []uint8{102, uint8(i%200 + 1)},
		})
		entries = append(entries, control.FibEntry{
			Prefix:      fmt.Sprintf("fd20:200:4:%x::/64", i),
			DstNodeID:   uint8(i%200 + 1),
			PrimaryPath: []uint8{101, uint8(i%200 + 1)},
			BackupPath:  []uint8{102, uint8(i%200 + 1)},
		})
	}
	entries = append(entries, control.FibEntry{Prefix: "fd20:200:4:9::42/128", DstNodeID: 42, PrimaryPath: []uint8{101, 42}, BackupPath: []uint8{102, 42}})

	if applied, err := store.Replace(1, entries); err != nil || !applied {
		t.Fatalf("Replace 1000+ routes: applied=%v err=%v", applied, err)
	}

	checks := []struct {
		ip       string
		want     []uint8
		upFn     func(uint8) bool
		wantBkp  bool
	}{
		{"10.200.4.42", []uint8{101, 42}, nil, false},
		{"10.200.4.42", []uint8{102, 42}, func(id uint8) bool { return id != 101 }, true},
		{"10.200.4.43", []uint8{101, 5}, nil, false},
		{"10.10.200.1", []uint8{101, 1}, nil, false},
		{"8.8.8.8", []uint8{101, 250}, nil, false},
		{"fd20:200:4:9::42", []uint8{101, 42}, nil, false},
		{"fd20:200:4:9::42", []uint8{102, 42}, func(id uint8) bool { return id != 101 }, true},
		{"fd20:200:4:9::43", []uint8{101, 10}, nil, false},
		{"fd20:200:10::1", []uint8{101, 17}, nil, false},
		{"fd20::9999", []uint8{101, 1}, nil, false},
	}
	for _, tc := range checks {
		got, bkp, ok := store.Lookup(netip.MustParseAddr(tc.ip), tc.upFn)
		if !ok || bkp != tc.wantBkp || !slices.Equal(got, tc.want) {
			t.Fatalf("Lookup(%s): got=%v bkp=%v ok=%v, want=%v bkp=%v", tc.ip, got, bkp, ok, tc.want, tc.wantBkp)
		}
	}
}

func BenchmarkLookup1000Routes(b *testing.B) {
	store := NewStore("")
	entries := make([]control.FibEntry, 0, 1024)
	for i := range 256 {
		for j := range 4 {
			entries = append(entries, control.FibEntry{
				Prefix:      fmt.Sprintf("10.%d.%d.0/24", j, i),
				DstNodeID:   uint8(i%200 + 1),
				PrimaryPath: []uint8{101, uint8(i%200 + 1)},
				BackupPath:  []uint8{102, uint8(i%200 + 1)},
			})
		}
	}
	if _, err := store.Replace(1, entries); err != nil {
		b.Fatal(err)
	}
	dst := netip.MustParseAddr("10.3.200.42")
	for b.Loop() {
		_, _, _ = store.Lookup(dst, nil)
	}
}
