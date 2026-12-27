// Package version exposes build-time version metadata injected via -ldflags.
package version

import (
	"fmt"
	"runtime"
)

var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String returns a single-line human-readable version summary.
func String(binary string) string {
	return fmt.Sprintf("%s %s (commit=%s built=%s %s/%s %s)",
		binary, Version, Commit, Date, runtime.GOOS, runtime.GOARCH, runtime.Version())
}
