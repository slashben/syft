package profiler

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"time"

	"github.com/anchore/syft/internal/sbomsync"
	"github.com/anchore/syft/internal/task"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/event/monitor"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source/directorysource"
	"github.com/wagoodman/go-progress"
)

// RunSerialProfile runs SBOM generation in serial mode, capturing per-cataloger
// memory deltas by executing each task individually with ReadMemStats before and after.
func RunSerialProfile(ctx context.Context, cfg ProfileConfig) (*ProfileResult, error) {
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
	sbomCfg = sbomCfg.WithParallelism(1)

	srcMetadata := src.Describe()

	// Set up context with executors, temp dirs, license scanner
	ctx, err = syft.SetupContext(ctx, sbomCfg)
	if err != nil {
		return nil, fmt.Errorf("setting up context: %w", err)
	}

	// Build task groups from config
	taskGroups, err := sbomCfg.MakeTaskGroups(srcMetadata)
	if err != nil {
		return nil, fmt.Errorf("making task groups: %w", err)
	}

	// Get file resolver
	resolver, err := src.FileResolver(sbomCfg.Search.Scope)
	if err != nil {
		return nil, fmt.Errorf("getting file resolver: %w", err)
	}

	// Initialize SBOM
	s := sbom.SBOM{
		Source: srcMetadata,
		Artifacts: sbom.Artifacts{
			Packages: pkg.NewCollection(),
		},
	}
	builder := sbomsync.NewBuilder(&s)

	// Capture baseline
	fmt.Println("  Capturing baseline heap profile...")
	if err := CaptureHeapProfile(filepath.Join(outDir, "heap-baseline.pprof")); err != nil {
		return nil, fmt.Errorf("capturing baseline profile: %w", err)
	}

	// Start monitor
	mon := NewMonitor(100 * time.Millisecond)
	mon.PeakCallback = func(sample MemSample) {
		_ = CaptureHeapProfile(filepath.Join(outDir, "heap-peak.pprof"))
	}
	mon.Start()

	// Execute tasks one by one, measuring deltas
	var deltas []CatalogerDelta
	start := time.Now()

	for _, group := range taskGroups {
		for _, t := range group {
			name := t.Name()
			fmt.Printf("    Running cataloger: %s\n", name)

			runtime.GC()
			var msBefore runtime.MemStats
			runtime.ReadMemStats(&msBefore)
			taskStart := time.Now()

			// Create a no-op TaskProgress since RunTask requires a non-nil progress tracker
			prog := &monitor.TaskProgress{
				AtomicStage: progress.NewAtomicStage(""),
				Manual:      progress.NewManual(-1),
			}
			err := task.RunTask(ctx, t, resolver, builder, prog)

			taskDuration := time.Since(taskStart)

			var msAfter runtime.MemStats
			runtime.ReadMemStats(&msAfter)

			if err != nil {
				fmt.Printf("    WARNING: cataloger %s failed: %v\n", name, err)
			}

			deltas = append(deltas, CatalogerDelta{
				Name:             name,
				HeapInuseBefore:  msBefore.HeapInuse,
				HeapInuseAfter:   msAfter.HeapInuse,
				TotalAllocBefore: msBefore.TotalAlloc,
				TotalAllocAfter:  msAfter.TotalAlloc,
				DurationMs:       taskDuration.Milliseconds(),
			})

			fmt.Printf("      HeapInuse: %s -> %s MB (delta: %+.1f MB), TotalAlloc delta: %.1f MB, Duration: %s\n",
				FormatMB(msBefore.HeapInuse),
				FormatMB(msAfter.HeapInuse),
				float64(msAfter.HeapInuse-msBefore.HeapInuse)/(1024*1024),
				float64(msAfter.TotalAlloc-msBefore.TotalAlloc)/(1024*1024),
				taskDuration.Round(time.Millisecond),
			)
		}
	}

	duration := time.Since(start)
	mon.Stop()

	// Capture post-completion heap profile
	fmt.Println("  Capturing post-completion heap profile...")
	if err := CaptureHeapProfile(filepath.Join(outDir, "heap-complete.pprof")); err != nil {
		return nil, fmt.Errorf("capturing completion profile: %w", err)
	}

	// Collect results
	samples := mon.Samples()
	peak := mon.Peak()

	var finalMS runtime.MemStats
	runtime.ReadMemStats(&finalMS)

	summary := RunSummary{
		ImageDir:      cfg.ImageDir,
		SyftVersion:   "v1.32.0",
		Parallelism:   1,
		DurationMs:    duration.Milliseconds(),
		PeakRSSBytes:  peak.VmRSS,
		PeakRssAnon:   peak.RssAnon,
		PeakRssFile:   peak.RssFile,
		PeakHeapInuse: peak.HeapInuse,
		TotalAlloc:    finalMS.TotalAlloc,
		NumGC:         finalMS.NumGC,
		PackagesFound: s.Artifacts.Packages.PackageCount(),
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
	if err := WriteCatalogerDeltas(filepath.Join(outDir, "cataloger-deltas.csv"), deltas); err != nil {
		return nil, fmt.Errorf("writing cataloger deltas: %w", err)
	}

	fmt.Printf("  Done. Duration: %s, Peak RSS: %s MB (Anon: %s MB, File: %s MB), Peak HeapInuse: %s MB, Packages: %d, Catalogers: %d\n",
		duration.Round(time.Millisecond),
		FormatMB(peak.VmRSS),
		FormatMB(peak.RssAnon),
		FormatMB(peak.RssFile),
		FormatMB(peak.HeapInuse),
		s.Artifacts.Packages.PackageCount(),
		len(deltas),
	)

	return &ProfileResult{
		Summary: summary,
		Samples: samples,
		Deltas:  deltas,
	}, nil
}
