package profiler

import (
	"fmt"
	"sort"

	"github.com/anchore/syft/internal/capabilities"
	"github.com/anchore/syft/internal/task"
)

// ListCatalogerNames returns a sorted list of all available package cataloger names.
func ListCatalogerNames() ([]string, error) {
	factories := task.DefaultPackageTaskFactories()
	cfg := task.DefaultCatalogingFactoryConfig()
	tasks, err := factories.Tasks(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating tasks from factories: %w", err)
	}

	infos := capabilities.ExtractCatalogerInfo(tasks)
	names := make([]string, 0, len(infos))
	for _, info := range infos {
		names = append(names, info.Name)
	}
	sort.Strings(names)
	return names, nil
}
