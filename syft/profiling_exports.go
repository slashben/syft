package syft

import (
	"context"

	"github.com/anchore/syft/internal/task"
	"github.com/anchore/syft/syft/source"
)

// SetupContext is an exported wrapper around setupContext for profiling tools.
func SetupContext(ctx context.Context, cfg *CreateSBOMConfig) (context.Context, error) {
	return setupContext(ctx, cfg)
}

// MakeTaskGroups is an exported wrapper for profiling tools.
func (cfg *CreateSBOMConfig) MakeTaskGroups(srcMetadata source.Description) ([][]task.Task, error) {
	groups, _, err := cfg.makeTaskGroups(srcMetadata)
	return groups, err
}
