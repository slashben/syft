package profiler

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"time"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/source/directorysource"
)

// IsolationConfig holds configuration for isolation runs.
type IsolationConfig struct {
	ImageDir   string
	OutputDir  string
	Catalogers []string // if empty, auto-discovers all catalogers
	TopNPprof  int      // capture pprof for top N catalogers by peak HeapInuse (0 = none)
}

// RunIsolation runs each cataloger independently and measures memory.
func RunIsolation(ctx context.Context, cfg IsolationConfig) ([]CatalogerIsolationResult, error) {
	outDir := filepath.Join(cfg.OutputDir, "isolation")

	catalogers := cfg.Catalogers
	if len(catalogers) == 0 {
		var err error
		catalogers, err = ListCatalogerNames()
		if err != nil {
			return nil, fmt.Errorf("listing catalogers: %w", err)
		}
	}

	fmt.Printf("  Running %d catalogers in isolation...\n", len(catalogers))

	var results []CatalogerIsolationResult

	for i, name := range catalogers {
		fmt.Printf("  [%d/%d] %s: ", i+1, len(catalogers), name)

		result, err := runSingleCataloger(ctx, cfg.ImageDir, name)
		if err != nil {
			fmt.Printf("ERROR: %v\n", err)
			continue
		}

		results = append(results, *result)
		fmt.Printf("Peak RSS: %s MB, Peak HeapInuse: %s MB, TotalAlloc: %s MB, Packages: %d, Duration: %dms\n",
			FormatMB(result.PeakRSS),
			FormatMB(result.PeakHeapInuse),
			FormatMB(result.TotalAlloc),
			result.PackagesFound,
			result.DurationMs,
		)
	}

	// Write results
	if err := WriteIsolationResults(filepath.Join(outDir, "cataloger-results.csv"), results); err != nil {
		return nil, fmt.Errorf("writing isolation results: %w", err)
	}

	// Optionally capture pprof for top offenders
	if cfg.TopNPprof > 0 {
		topN := topCatalogersByHeap(results, cfg.TopNPprof)
		fmt.Printf("  Capturing pprof for top %d catalogers...\n", len(topN))
		for _, name := range topN {
			fmt.Printf("    Re-running %s with pprof...\n", name)

			runtime.GC()

			// Re-run the cataloger
			_, _ = runSingleCataloger(ctx, cfg.ImageDir, name)

			// Capture heap profile after this run
			pprofPath := filepath.Join(outDir, "per-cataloger", name+".pprof")
			if err := CaptureHeapProfile(pprofPath); err != nil {
				fmt.Printf("    WARNING: failed to capture pprof for %s: %v\n", name, err)
			}
		}
	}

	fmt.Printf("  Done. %d/%d catalogers completed.\n", len(results), len(catalogers))
	return results, nil
}

func runSingleCataloger(ctx context.Context, imageDir, catalogerName string) (*CatalogerIsolationResult, error) {
	// Force GC to get clean baseline
	runtime.GC()

	src, err := directorysource.New(directorysource.Config{
		Path: imageDir,
	})
	if err != nil {
		return nil, fmt.Errorf("creating source: %w", err)
	}
	defer src.Close()

	sbomCfg := syft.DefaultCreateSBOMConfig()
	sbomCfg.ToolName = "syft-profiler"
	sbomCfg.ToolVersion = "dev"
	sbomCfg = sbomCfg.WithParallelism(1)

	// Use WithDefaults("none") to clear the default cataloger set, then add only
	// the single cataloger we want. Using WithExpression("+name") would ADD to the
	// defaults, running all default catalogers plus the named one. By setting
	// defaults to a non-existent tag ("none"), the default package cataloger set
	// becomes empty, and WithAdditions selects only the target cataloger.
	sbomCfg = sbomCfg.WithCatalogerSelection(
		cataloging.NewSelectionRequest().
			WithDefaults("none").
			WithAdditions(catalogerName),
	)

	// Monitor during this run
	mon := NewMonitor(50 * time.Millisecond)
	mon.Start()

	start := time.Now()
	sbomResult, err := syft.CreateSBOM(ctx, src, sbomCfg)
	duration := time.Since(start)

	mon.Stop()

	if err != nil {
		return nil, err
	}

	peak := mon.Peak()

	var finalMS runtime.MemStats
	runtime.ReadMemStats(&finalMS)

	pkgCount := 0
	if sbomResult != nil && sbomResult.Artifacts.Packages != nil {
		pkgCount = sbomResult.Artifacts.Packages.PackageCount()
	}

	// Note: TotalAlloc is cumulative across the entire process lifetime and cannot
	// be reset. When running catalogers sequentially, this value grows monotonically.
	// Compute deltas between runs during analysis if per-cataloger allocation is needed.
	return &CatalogerIsolationResult{
		Name:          catalogerName,
		PeakRSS:       peak.VmRSS,
		PeakHeapInuse: peak.HeapInuse,
		TotalAlloc:    finalMS.TotalAlloc,
		DurationMs:    duration.Milliseconds(),
		PackagesFound: pkgCount,
	}, nil
}

func topCatalogersByHeap(results []CatalogerIsolationResult, n int) []string {
	// Simple selection sort for top N
	type kv struct {
		name string
		heap uint64
	}
	items := make([]kv, len(results))
	for i, r := range results {
		items[i] = kv{r.Name, r.PeakHeapInuse}
	}
	// Sort descending by heap
	for i := 0; i < len(items); i++ {
		for j := i + 1; j < len(items); j++ {
			if items[j].heap > items[i].heap {
				items[i], items[j] = items[j], items[i]
			}
		}
	}
	if n > len(items) {
		n = len(items)
	}
	names := make([]string, n)
	for i := 0; i < n; i++ {
		names[i] = items[i].name
	}
	return names
}
