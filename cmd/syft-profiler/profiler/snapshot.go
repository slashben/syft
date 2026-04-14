package profiler

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
)

// CaptureHeapProfile writes a pprof heap profile to the given path.
// It forces a GC first to get accurate in-use data.
func CaptureHeapProfile(path string) error {
	runtime.GC() // get up-to-date statistics
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("creating directory for %s: %w", path, err)
	}
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("creating %s: %w", path, err)
	}
	defer f.Close()
	if err := pprof.WriteHeapProfile(f); err != nil {
		return fmt.Errorf("writing heap profile to %s: %w", path, err)
	}
	return nil
}
