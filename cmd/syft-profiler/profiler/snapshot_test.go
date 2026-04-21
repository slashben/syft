package profiler

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCaptureHeapProfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "subdir", "test.pprof")

	err := CaptureHeapProfile(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("profile file not created: %v", err)
	}
	if info.Size() == 0 {
		t.Error("profile file is empty")
	}
}
