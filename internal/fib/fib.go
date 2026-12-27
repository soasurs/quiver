// Package fib provides an atomic, longest-prefix-match forwarding table with cache persistence.
package fib

import (
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"

	"github.com/soasurs/quiver/internal/control"
)

const fibHashThreshold = 8

// Route is a parsed FIB entry with primary and backup source-routed paths.
type Route struct {
	Prefix      netip.Prefix
	DstNodeID   uint8
	PrimaryPath []uint8
	BackupPath  []uint8
}

type snapshot struct {
	epoch   uint64
	v4      []Route
	v6      []Route
	v4Lens  []int
	v4ByLen [33]map[uint32]Route
	v6Lens  []int
	v6ByLen [129]map[[2]uint64]Route
}

func v4MaskedKey(addr netip.Addr, bits int) uint32 {
	if bits == 0 {
		return 0
	}
	b := addr.As4()
	v := binary.BigEndian.Uint32(b[:])
	mask := uint32(0xFFFFFFFF) << (32 - bits)
	return v & mask
}

func v6MaskedKey(addr netip.Addr, bits int) [2]uint64 {
	if bits == 0 {
		return [2]uint64{}
	}
	b := addr.As16()
	hi := binary.BigEndian.Uint64(b[0:8])
	lo := binary.BigEndian.Uint64(b[8:16])
	if bits <= 64 {
		return [2]uint64{hi & (uint64(0xFFFFFFFFFFFFFFFF) << (64 - bits)), 0}
	}
	return [2]uint64{hi, lo & (uint64(0xFFFFFFFFFFFFFFFF) << (128 - bits))}
}

func selectRoutePath(rt *Route, isNextHopUp func(uint8) bool) (path []uint8, usedBackup bool, ok bool) {
	if len(rt.PrimaryPath) > 0 && (isNextHopUp == nil || isNextHopUp(rt.PrimaryPath[0])) {
		return rt.PrimaryPath, false, true
	}
	if len(rt.BackupPath) > 0 && (isNextHopUp == nil || isNextHopUp(rt.BackupPath[0])) {
		return rt.BackupPath, true, true
	}
	if len(rt.PrimaryPath) > 0 {
		return rt.PrimaryPath, false, true
	}
	return nil, false, false
}

type cacheFile struct {
	Epoch   uint64             `json:"epoch"`
	Entries []control.FibEntry `json:"entries"`
}

// Store holds an atomically swapped FIB snapshot and optionally persists updates to disk.
type Store struct {
	cachePath string
	snap      atomic.Pointer[snapshot]
}

// NewStore creates an empty FIB store. If cachePath is non-empty, updates are saved atomically.
func NewStore(cachePath string) *Store {
	s := &Store{cachePath: cachePath}
	s.snap.Store(&snapshot{})
	return s
}

// Epoch returns the currently loaded FIB epoch.
func (s *Store) Epoch() uint64 {
	return s.snap.Load().epoch
}

// Routes returns a copy of all currently installed routes.
func (s *Store) Routes() []Route {
	cur := s.snap.Load()
	out := make([]Route, 0, len(cur.v4)+len(cur.v6))
	out = append(out, cur.v4...)
	out = append(out, cur.v6...)
	return out
}

// LoadCache restores a previously saved FIB snapshot from disk for Fail-Static startup.
func (s *Store) LoadCache(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cf cacheFile
	if err := json.Unmarshal(data, &cf); err != nil {
		return fmt.Errorf("fib: parse cache %s: %w", path, err)
	}
	_, err = s.apply(cf.Epoch, cf.Entries, false)
	return err
}

// Replace installs entries if epoch is greater than the current epoch.
// Returns applied=false when epoch is stale (older than or equal to current when epoch > 0).
func (s *Store) Replace(epoch uint64, entries []control.FibEntry) (applied bool, err error) {
	return s.apply(epoch, entries, true)
}

func (s *Store) apply(epoch uint64, entries []control.FibEntry, persist bool) (bool, error) {
	cur := s.snap.Load()
	if epoch > 0 && cur.epoch > 0 && epoch < cur.epoch {
		return false, nil
	}
	next := &snapshot{epoch: epoch}
	for _, e := range entries {
		pfx, err := netip.ParsePrefix(e.Prefix)
		if err != nil {
			return false, fmt.Errorf("fib: invalid prefix %q: %w", e.Prefix, err)
		}
		pfx = pfx.Masked()
		rt := Route{
			Prefix:      pfx,
			DstNodeID:   e.DstNodeID,
			PrimaryPath: slices.Clone(e.PrimaryPath),
			BackupPath:  slices.Clone(e.BackupPath),
		}
		if pfx.Addr().Is4() {
			next.v4 = append(next.v4, rt)
		} else {
			next.v6 = append(next.v6, rt)
		}
	}
	byBitsDesc := func(a, b Route) int {
		if a.Prefix.Bits() != b.Prefix.Bits() {
			if a.Prefix.Bits() > b.Prefix.Bits() {
				return -1
			}
			return 1
		}
		return a.Prefix.Addr().Compare(b.Prefix.Addr())
	}
	slices.SortFunc(next.v4, byBitsDesc)
	slices.SortFunc(next.v6, byBitsDesc)
	if len(next.v4) > fibHashThreshold {
		lastLen := -1
		for _, rt := range next.v4 {
			bits := rt.Prefix.Bits()
			if bits != lastLen {
				next.v4Lens = append(next.v4Lens, bits)
				next.v4ByLen[bits] = make(map[uint32]Route)
				lastLen = bits
			}
			next.v4ByLen[bits][v4MaskedKey(rt.Prefix.Addr(), bits)] = rt
		}
	}
	if len(next.v6) > fibHashThreshold {
		lastLen := -1
		for _, rt := range next.v6 {
			bits := rt.Prefix.Bits()
			if bits != lastLen {
				next.v6Lens = append(next.v6Lens, bits)
				next.v6ByLen[bits] = make(map[[2]uint64]Route)
				lastLen = bits
			}
			next.v6ByLen[bits][v6MaskedKey(rt.Prefix.Addr(), bits)] = rt
		}
	}
	s.snap.Store(next)

	if persist && s.cachePath != "" {
		if err := s.saveCache(epoch, entries); err != nil {
			return true, err
		}
	}
	return true, nil
}

func (s *Store) saveCache(epoch uint64, entries []control.FibEntry) error {
	if err := os.MkdirAll(filepath.Dir(s.cachePath), 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(cacheFile{Epoch: epoch, Entries: entries}, jsontext.WithIndent("  "))
	if err != nil {
		return err
	}
	tmp := s.cachePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.cachePath)
}

// Lookup selects the longest-prefix-match route for dst.
// Small tables (<= 8 entries) use an L1-friendly linear scan; larger tables use
// per-prefix-length hash maps ordered from longest to shortest prefix.
// When isNextHopUp is non-nil and reports the primary first-hop as down,
// BackupPath is returned immediately for local Fast Reroute.
func (s *Store) Lookup(dst netip.Addr, isNextHopUp func(uint8) bool) (path []uint8, usedBackup bool, ok bool) {
	if !dst.IsValid() {
		return nil, false, false
	}
	dst = dst.Unmap()
	cur := s.snap.Load()
	if dst.Is4() {
		if len(cur.v4) > fibHashThreshold {
			for _, bits := range cur.v4Lens {
				if rt, found := cur.v4ByLen[bits][v4MaskedKey(dst, bits)]; found {
					return selectRoutePath(&rt, isNextHopUp)
				}
			}
			return nil, false, false
		}
		for i := range cur.v4 {
			if cur.v4[i].Prefix.Contains(dst) {
				return selectRoutePath(&cur.v4[i], isNextHopUp)
			}
		}
		return nil, false, false
	}
	if len(cur.v6) > fibHashThreshold {
		for _, bits := range cur.v6Lens {
			if rt, found := cur.v6ByLen[bits][v6MaskedKey(dst, bits)]; found {
				return selectRoutePath(&rt, isNextHopUp)
			}
		}
		return nil, false, false
	}
	for i := range cur.v6 {
		if cur.v6[i].Prefix.Contains(dst) {
			return selectRoutePath(&cur.v6[i], isNextHopUp)
		}
	}
	return nil, false, false
}
