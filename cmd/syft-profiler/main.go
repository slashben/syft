package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

func main() {
	root := &cobra.Command{
		Use:   "syft-profiler",
		Short: "Memory profiling tool for syft SBOM generation",
	}

	var imageDir, outputDir string
	var serial bool

	profileCmd := &cobra.Command{
		Use:   "profile",
		Short: "Run full SBOM generation with memory profiling (Layers 1+2)",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Printf("profile: image-dir=%s output=%s serial=%v\n", imageDir, outputDir, serial)
			return nil
		},
	}
	profileCmd.Flags().StringVar(&imageDir, "image-dir", "", "Path to extracted image filesystem (required)")
	profileCmd.Flags().StringVar(&outputDir, "output", "./results", "Output directory for profiling results")
	profileCmd.Flags().BoolVar(&serial, "serial", false, "Run in serial mode (Parallelism=1) with per-cataloger deltas")
	profileCmd.MarkFlagRequired("image-dir")

	isolateCmd := &cobra.Command{
		Use:   "isolate",
		Short: "Run each cataloger in isolation measuring memory (Layer 3)",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Printf("isolate: image-dir=%s output=%s\n", imageDir, outputDir)
			return nil
		},
	}
	isolateCmd.Flags().StringVar(&imageDir, "image-dir", "", "Path to extracted image filesystem (required)")
	isolateCmd.Flags().StringVar(&outputDir, "output", "./results", "Output directory for profiling results")
	isolateCmd.MarkFlagRequired("image-dir")

	allCmd := &cobra.Command{
		Use:   "all",
		Short: "Run all profiling modes (profile, profile --serial, isolate)",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Printf("all: image-dir=%s output=%s\n", imageDir, outputDir)
			return nil
		},
	}
	allCmd.Flags().StringVar(&imageDir, "image-dir", "", "Path to extracted image filesystem (required)")
	allCmd.Flags().StringVar(&outputDir, "output", "./results", "Output directory for profiling results")
	allCmd.MarkFlagRequired("image-dir")

	root.AddCommand(profileCmd, isolateCmd, allCmd)

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
