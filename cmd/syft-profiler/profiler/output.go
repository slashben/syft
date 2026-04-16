package profiler

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// RunSummary contains metadata about a profiling run.
type RunSummary struct {
	ImageDir       string    `json:"image_dir"`
	SyftVersion    string    `json:"syft_version"`
	Parallelism    int       `json:"parallelism"`
	DurationMs     int64     `json:"duration_ms"`
	PeakRSSBytes   uint64    `json:"peak_rss_bytes"`
	PeakRssAnon    uint64    `json:"peak_rss_anon_bytes"`
	PeakRssFile    uint64    `json:"peak_rss_file_bytes"`
	PeakHeapInuse  uint64    `json:"peak_heap_inuse_bytes"`
	TotalAlloc     uint64    `json:"total_alloc_bytes"`
	NumGC          uint32    `json:"num_gc"`
	PackagesFound  int       `json:"packages_found"`
	Timestamp      time.Time `json:"timestamp"`
}

// CatalogerDelta records memory change across one cataloger in a serial run.
type CatalogerDelta struct {
	Name             string
	HeapInuseBefore  uint64
	HeapInuseAfter   uint64
	TotalAllocBefore uint64
	TotalAllocAfter  uint64
	DurationMs       int64
}

// CatalogerIsolationResult records memory usage for a single-cataloger run.
type CatalogerIsolationResult struct {
	Name          string
	PeakRSS       uint64
	PeakHeapInuse uint64
	TotalAlloc    uint64
	DurationMs    int64
	PackagesFound int
}

// WriteTimeSeries writes MemSample slice to CSV.
func WriteTimeSeries(path string, samples []MemSample) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	w.Write([]string{"elapsed_ms", "heap_alloc_bytes", "heap_inuse_bytes", "sys_bytes", "total_alloc_bytes", "num_gc", "vm_rss_bytes", "rss_anon_bytes", "rss_file_bytes"})
	for _, s := range samples {
		w.Write([]string{
			fmt.Sprintf("%d", s.Timestamp.Milliseconds()),
			fmt.Sprintf("%d", s.HeapAlloc),
			fmt.Sprintf("%d", s.HeapInuse),
			fmt.Sprintf("%d", s.Sys),
			fmt.Sprintf("%d", s.TotalAlloc),
			fmt.Sprintf("%d", s.NumGC),
			fmt.Sprintf("%d", s.VmRSS),
			fmt.Sprintf("%d", s.RssAnon),
			fmt.Sprintf("%d", s.RssFile),
		})
	}
	return nil
}

// WriteSummary writes RunSummary as JSON.
func WriteSummary(path string, summary RunSummary) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// WriteCatalogerDeltas writes per-cataloger delta CSV.
func WriteCatalogerDeltas(path string, deltas []CatalogerDelta) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	w.Write([]string{"cataloger", "heap_inuse_before_bytes", "heap_inuse_after_bytes", "heap_inuse_delta_bytes", "total_alloc_before_bytes", "total_alloc_after_bytes", "total_alloc_delta_bytes", "duration_ms"})
	for _, d := range deltas {
		w.Write([]string{
			d.Name,
			fmt.Sprintf("%d", d.HeapInuseBefore),
			fmt.Sprintf("%d", d.HeapInuseAfter),
			fmt.Sprintf("%d", d.HeapInuseAfter-d.HeapInuseBefore),
			fmt.Sprintf("%d", d.TotalAllocBefore),
			fmt.Sprintf("%d", d.TotalAllocAfter),
			fmt.Sprintf("%d", d.TotalAllocAfter-d.TotalAllocBefore),
			fmt.Sprintf("%d", d.DurationMs),
		})
	}
	return nil
}

// WriteIsolationResults writes per-cataloger isolation CSV.
func WriteIsolationResults(path string, results []CatalogerIsolationResult) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	w.Write([]string{"cataloger", "peak_rss_bytes", "peak_heap_inuse_bytes", "total_alloc_bytes", "duration_ms", "packages_found"})
	for _, r := range results {
		w.Write([]string{
			r.Name,
			fmt.Sprintf("%d", r.PeakRSS),
			fmt.Sprintf("%d", r.PeakHeapInuse),
			fmt.Sprintf("%d", r.TotalAlloc),
			fmt.Sprintf("%d", r.DurationMs),
			fmt.Sprintf("%d", r.PackagesFound),
		})
	}
	return nil
}
