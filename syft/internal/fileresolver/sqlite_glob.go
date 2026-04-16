package fileresolver

import (
	"path"
	"strings"

	"github.com/bmatcuk/doublestar/v4"

	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
)

// globQuery represents a SQL query plus an optional Go-side post-filter.
type globQuery struct {
	sql     string
	args    []any
	pattern string // if non-empty, results must also match this doublestar pattern
}

// globToQuery translates a glob pattern into a SQL query with optional post-filter.
// The SQL narrows results using indexed columns (basename, extension), then
// doublestar.Match does the full pattern matching in Go.
func globToQuery(pattern string) globQuery {
	dirType := int(stereoscopeFile.TypeDirectory)

	_, base := path.Split(pattern)

	// basename is a literal (no wildcards) → indexed basename lookup
	if !strings.ContainsAny(base, "*?[") && base != "" {
		return globQuery{
			sql:     "SELECT real_path FROM files WHERE basename = ? AND file_type != ?",
			args:    []any{base, dirType},
			pattern: pattern, // post-filter for path constraint (e.g., **/lib/dpkg/status)
		}
	}

	// basename is *.ext → indexed extension lookup
	if strings.HasPrefix(base, "*.") && !strings.ContainsAny(base[2:], "*?[") {
		ext := base[1:] // e.g., ".jar"
		return globQuery{
			sql:     "SELECT real_path FROM files WHERE extension = ? AND file_type != ?",
			args:    []any{ext, dirType},
			pattern: pattern,
		}
	}

	// fallback — query all non-directory files, filter in Go
	return globQuery{
		sql:     "SELECT real_path FROM files WHERE file_type != ?",
		args:    []any{dirType},
		pattern: pattern,
	}
}

// matchesGlob checks if a path matches a doublestar pattern.
// Returns true if pattern is empty (no filter needed).
func matchesGlob(pattern, path string) bool {
	if pattern == "" {
		return true
	}
	matched, _ := doublestar.Match(pattern, path)
	return matched
}
