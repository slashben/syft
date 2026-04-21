package main

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	_ "modernc.org/sqlite"

	"github.com/anchore/syft/cmd/syft-profiler/profiler"
)

func main() {
	root := &cobra.Command{
		Use:   "syft-profiler",
		Short: "Memory profiling tool for syft SBOM generation",
	}

	var imageDir, outputDir string
	var serial bool
	var topNPprof int

	profileCmd := &cobra.Command{
		Use:   "profile",
		Short: "Run SBOM generation with memory profiling (Layers 1+2)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()

			if serial {
				fmt.Println("Running serial profile with per-cataloger deltas...")
				_, err := profiler.RunSerialProfile(ctx, profiler.ProfileConfig{
					ImageDir:  imageDir,
					OutputDir: outputDir,
					Serial:    true,
					Label:     "serial-run",
				})
				return err
			}

			fmt.Println("Running full profile (parallel)...")
			_, err := profiler.RunProfile(ctx, profiler.ProfileConfig{
				ImageDir:  imageDir,
				OutputDir: outputDir,
				Serial:    false,
				Label:     "full-run",
			})
			return err
		},
	}
	profileCmd.Flags().StringVar(&imageDir, "image-dir", "", "Path to extracted image filesystem (required)")
	profileCmd.Flags().StringVar(&outputDir, "output", "./results", "Output directory for profiling results")
	profileCmd.Flags().BoolVar(&serial, "serial", false, "Run in serial mode with per-cataloger deltas")
	profileCmd.MarkFlagRequired("image-dir")

	isolateCmd := &cobra.Command{
		Use:   "isolate",
		Short: "Run each cataloger in isolation measuring memory (Layer 3)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()
			fmt.Println("Running cataloger isolation profiling...")
			_, err := profiler.RunIsolation(ctx, profiler.IsolationConfig{
				ImageDir:  imageDir,
				OutputDir: outputDir,
				TopNPprof: topNPprof,
			})
			return err
		},
	}
	isolateCmd.Flags().StringVar(&imageDir, "image-dir", "", "Path to extracted image filesystem (required)")
	isolateCmd.Flags().StringVar(&outputDir, "output", "./results", "Output directory for profiling results")
	isolateCmd.Flags().IntVar(&topNPprof, "top-pprof", 5, "Capture pprof for top N catalogers by heap usage")
	isolateCmd.MarkFlagRequired("image-dir")

	allCmd := &cobra.Command{
		Use:   "all",
		Short: "Run all profiling modes",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := context.Background()

			fmt.Println("=== Phase 1: Full parallel profile ===")
			_, err := profiler.RunProfile(ctx, profiler.ProfileConfig{
				ImageDir:  imageDir,
				OutputDir: outputDir,
				Label:     "full-run",
			})
			if err != nil {
				return fmt.Errorf("full profile failed: %w", err)
			}

			fmt.Println("\n=== Phase 2: Serial profile with per-cataloger deltas ===")
			_, err = profiler.RunSerialProfile(ctx, profiler.ProfileConfig{
				ImageDir:  imageDir,
				OutputDir: outputDir,
				Serial:    true,
				Label:     "serial-run",
			})
			if err != nil {
				return fmt.Errorf("serial profile failed: %w", err)
			}

			fmt.Println("\n=== Phase 3: Cataloger isolation ===")
			_, err = profiler.RunIsolation(ctx, profiler.IsolationConfig{
				ImageDir:  imageDir,
				OutputDir: outputDir,
				TopNPprof: topNPprof,
			})
			if err != nil {
				return fmt.Errorf("isolation profiling failed: %w", err)
			}

			fmt.Println("\n=== All phases complete ===")
			return nil
		},
	}
	allCmd.Flags().StringVar(&imageDir, "image-dir", "", "Path to extracted image filesystem (required)")
	allCmd.Flags().StringVar(&outputDir, "output", "./results", "Output directory for profiling results")
	allCmd.Flags().IntVar(&topNPprof, "top-pprof", 5, "Capture pprof for top N catalogers by heap usage")
	allCmd.MarkFlagRequired("image-dir")

	root.AddCommand(profileCmd, isolateCmd, allCmd)

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
