// Package fib provides an atomic, longest-prefix-match forwarding table with cache persistence.
package fib

import (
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

// Route is a parsed FIB entry with primary and backup source-routed paths.
type Route struct {
	Prefix      netip.Prefix
	DstNodeID   uint8
	PrimaryPath []uint8
	BackupPath  []uint8
}

type snapshot struct {
	epoch uint64
	v4    []Route
	v6    []Route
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
// When isNextHopUp is non-nil and reports the primary first-hop as down,
// BackupPath is returned immediately for local Fast Reroute.
func (s *Store) Lookup(dst netip.Addr, isNextHopUp func(uint8) bool) (path []uint8, usedBackup bool, ok bool) {
	if !dst.IsValid() {
		return nil, false, false
	}
	dst = dst.Unmap()
	cur := s.snap.Load()
	var table []Route
	if dst.Is4() {
		table = cur.v4
	} else {
		table = cur.v6
	}
	for _, rt := range table {
		if !rt.Prefix.Contains(dst) {
			continue
		}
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
	return nil, false, false
}
