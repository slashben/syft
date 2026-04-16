package profiler

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"time"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/source/directorysource"
)

// ProfileConfig holds configuration for a profiling run.
type ProfileConfig struct {
	ImageDir  string
	OutputDir string
	Serial    bool
	Label     string // subdirectory label (e.g., "full-run", "serial-run")
}

// ProfileResult holds the results of a profiling run.
type ProfileResult struct {
	Summary  RunSummary
	Samples  []MemSample
	Deltas   []CatalogerDelta // only populated in serial mode
}

// RunProfile executes an instrumented SBOM generation.
func RunProfile(ctx context.Context, cfg ProfileConfig) (*ProfileResult, error) {
	outDir := filepath.Join(cfg.OutputDir, cfg.Label)

	// Create the directory source
	src, err := directorysource.New(directorysource.Config{
		Path: cfg.ImageDir,
	})
	if err != nil {
		return nil, fmt.Errorf("creating directory source: %w", err)
	}
	defer src.Close()

	// Configure syft
	sbomCfg := syft.DefaultCreateSBOMConfig()
	sbomCfg.ToolName = "syft-profiler"
	sbomCfg.ToolVersion = "dev"

	parallelism := 0 // default
	if cfg.Serial {
		parallelism = 1
		sbomCfg = sbomCfg.WithParallelism(1)
	}

	// Capture baseline heap profile
	fmt.Println("  Capturing baseline heap profile...")
	if err := CaptureHeapProfile(filepath.Join(outDir, "heap-baseline.pprof")); err != nil {
		return nil, fmt.Errorf("capturing baseline profile: %w", err)
	}

	// Start memory monitor
	mon := NewMonitor(100 * time.Millisecond)
	mon.PeakCallback = func(s MemSample) {
		// Capture heap profile at new peak (overwrite previous peak)
		_ = CaptureHeapProfile(filepath.Join(outDir, "heap-peak.pprof"))
	}
	mon.Start()

	// Run SBOM generation
	fmt.Println("  Running CreateSBOM...")
	start := time.Now()
	sbomResult, err := syft.CreateSBOM(ctx, src, sbomCfg)
	duration := time.Since(start)

	mon.Stop()

	if err != nil {
		return nil, fmt.Errorf("CreateSBOM failed: %w", err)
	}

	// Capture post-completion heap profile
	fmt.Println("  Capturing post-completion heap profile...")
	if err := CaptureHeapProfile(filepath.Join(outDir, "heap-complete.pprof")); err != nil {
		return nil, fmt.Errorf("capturing completion profile: %w", err)
	}

	// Collect results
	samples := mon.Samples()
	peak := mon.Peak()

	// Read final MemStats for summary
	var finalMS runtime.MemStats
	runtime.ReadMemStats(&finalMS)

	pkgCount := 0
	if sbomResult != nil && sbomResult.Artifacts.Packages != nil {
		pkgCount = sbomResult.Artifacts.Packages.PackageCount()
	}

	summary := RunSummary{
		ImageDir:      cfg.ImageDir,
		SyftVersion:   "v1.32.0",
		Parallelism:   parallelism,
		DurationMs:    duration.Milliseconds(),
		PeakRSSBytes:  peak.VmRSS,
		PeakRssAnon:   peak.RssAnon,
		PeakRssFile:   peak.RssFile,
		PeakHeapInuse: peak.HeapInuse,
		TotalAlloc:    finalMS.TotalAlloc,
		NumGC:         finalMS.NumGC,
		PackagesFound: pkgCount,
		Timestamp:     time.Now(),
	}

	// Write outputs
	fmt.Println("  Writing results...")
	if err := WriteTimeSeries(filepath.Join(outDir, "memstats-timeseries.csv"), samples); err != nil {
		return nil, fmt.Errorf("writing time series: %w", err)
	}
	if err := WriteSummary(filepath.Join(outDir, "run-summary.json"), summary); err != nil {
		return nil, fmt.Errorf("writing summary: %w", err)
	}

	result := &ProfileResult{
		Summary: summary,
		Samples: samples,
	}

	fmt.Printf("  Done. Duration: %s, Peak RSS: %s MB (Anon: %s MB, File: %s MB), Peak HeapInuse: %s MB, Packages: %d\n",
		duration.Round(time.Millisecond),
		FormatMB(peak.VmRSS),
		FormatMB(peak.RssAnon),
		FormatMB(peak.RssFile),
		FormatMB(peak.HeapInuse),
		pkgCount,
	)

	return result, nil
}
