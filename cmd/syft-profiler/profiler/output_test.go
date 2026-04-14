package profiler

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWriteTimeSeries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "timeseries.csv")

	samples := []MemSample{
		{Timestamp: 100 * time.Millisecond, HeapAlloc: 1000, HeapInuse: 2000, Sys: 3000, TotalAlloc: 4000, NumGC: 1, VmRSS: 5000},
		{Timestamp: 200 * time.Millisecond, HeapAlloc: 1100, HeapInuse: 2100, Sys: 3100, TotalAlloc: 4100, NumGC: 1, VmRSS: 5100},
	}

	err := WriteTimeSeries(path, samples)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("could not open file: %v", err)
	}
	defer f.Close()

	records, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatalf("could not read csv: %v", err)
	}

	// header + 2 data rows
	if len(records) != 3 {
		t.Fatalf("expected 3 rows, got %d", len(records))
	}
	if records[0][0] != "elapsed_ms" {
		t.Errorf("unexpected header: %v", records[0])
	}
	if records[1][0] != "100" {
		t.Errorf("expected elapsed_ms=100, got %s", records[1][0])
	}
}

func TestWriteSummary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "summary.json")

	summary := RunSummary{
		ImageDir:      "/tmp/test",
		SyftVersion:   "v1.32.0",
		Parallelism:   0,
		DurationMs:    1234,
		PeakRSSBytes:  100 * 1024 * 1024,
		PeakHeapInuse: 80 * 1024 * 1024,
		PackagesFound: 42,
		Timestamp:     time.Now(),
	}

	err := WriteSummary(path, summary)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("could not read file: %v", err)
	}
	if len(data) == 0 {
		t.Error("summary file is empty")
	}
}
